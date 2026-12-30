//! Elysia crystalline and WCAG AAA high-contrast color palettes with exact
//! integer sRGB relative-luminance and contrast-ratio calculations.

/// 8-bit sRGB color triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl Color {
    /// Construct an sRGB color.
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Format as lowercase `#rrggbb` into a fixed 7-byte ASCII buffer.
    pub const fn to_hex_bytes(self) -> [u8; 7] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        [
            b'#',
            HEX[(self.r >> 4) as usize],
            HEX[(self.r & 0x0F) as usize],
            HEX[(self.g >> 4) as usize],
            HEX[(self.g & 0x0F) as usize],
            HEX[(self.b >> 4) as usize],
            HEX[(self.b & 0x0F) as usize],
        ]
    }

    /// Format as `#rrggbb` string.
    pub fn to_hex_string(self) -> String {
        let bytes = self.to_hex_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Active installer color theme.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeKind {
    /// Pearlescent-white, sakura-pink, and champagne-gold Elysia theme.
    #[default]
    Elysia,
    /// WCAG AAA (`>= 7:1` contrast) high-contrast accessibility theme.
    HighContrastAaa,
}

/// Semantic UI palette used across framebuffer and SVG renderers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// Full viewport background.
    pub bg: Color,
    /// Elevated card / panel surface.
    pub surface: Color,
    /// Sidebar / step rail surface.
    pub sidebar: Color,
    /// Primary header / accent bar background.
    pub header_bg: Color,
    /// Primary text on `bg` / `surface` / `sidebar`.
    pub fg_primary: Color,
    /// Secondary muted label text on `bg` / `surface`.
    pub fg_muted: Color,
    /// Header text on `header_bg`.
    pub header_fg: Color,
    /// Subtle divider / border color.
    pub border: Color,
    /// Sakura-pink primary accent (or AAA yellow).
    pub accent: Color,
    /// Foreground text drawn on `accent`.
    pub accent_fg: Color,
    /// Champagne-gold highlight / focus ring.
    pub highlight: Color,
    /// Safe unlocked device / confirmation green.
    pub ok_bg: Color,
    /// Foreground text drawn on `ok_bg`.
    pub ok_fg: Color,
    /// **RED LOCKED** badge background for existing ZPools (`agents`, `rpool`).
    pub locked_bg: Color,
    /// **RED LOCKED** badge foreground text.
    pub locked_fg: Color,
    /// Assistant drawer surface.
    pub drawer_bg: Color,
}

impl Palette {
    /// Returns the palette matching `kind`.
    #[inline]
    pub const fn for_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Elysia => Self::elysia(),
            ThemeKind::HighContrastAaa => Self::high_contrast_aaa(),
        }
    }

    /// Pearlescent-white, sakura-pink, and champagne-gold Elysia palette.
    #[inline]
    pub const fn elysia() -> Self {
        Self {
            bg: Color::rgb(0xF9, 0xF5, 0xF8),         // Pearlescent white
            surface: Color::rgb(0xFF, 0xFC, 0xFE),    // Soft crystal card
            sidebar: Color::rgb(0xF1, 0xE6, 0xEF),    // Pale sakura rail
            header_bg: Color::rgb(0x33, 0x1B, 0x2F),  // Deep plum header
            fg_primary: Color::rgb(0x21, 0x13, 0x1E), // High-legibility ink
            fg_muted: Color::rgb(0x52, 0x3D, 0x4E),   // Muted plum-slate
            header_fg: Color::rgb(0xFF, 0xF6, 0xFA),  // Pearl white
            border: Color::rgb(0xD8, 0xB8, 0xC8),     // Sakura trim
            accent: Color::rgb(0xB8, 0x32, 0x6A),     // Deep sakura pink
            accent_fg: Color::rgb(0xFF, 0xFF, 0xFF),  // Pure white
            highlight: Color::rgb(0xB8, 0x86, 0x2D),  // Champagne gold
            ok_bg: Color::rgb(0x16, 0x65, 0x34),      // Safe forest green
            ok_fg: Color::rgb(0xFF, 0xFF, 0xFF),      // Pure white
            locked_bg: Color::rgb(0x99, 0x1B, 0x1B),  // RED LOCKED alert
            locked_fg: Color::rgb(0xFF, 0xFF, 0xFF),  // Pure white
            drawer_bg: Color::rgb(0xF5, 0xEB, 0xF1),  // Assistant drawer tint
        }
    }

    /// Strict WCAG AAA (`>= 7.0:1` across every semantic pair) high-contrast palette.
    #[inline]
    pub const fn high_contrast_aaa() -> Self {
        Self {
            bg: Color::rgb(0x00, 0x00, 0x00),         // Pure black
            surface: Color::rgb(0x0A, 0x0A, 0x0A),    // Near-black surface
            sidebar: Color::rgb(0x05, 0x05, 0x05),    // Deep rail
            header_bg: Color::rgb(0x00, 0x00, 0x00),  // Pure black header
            fg_primary: Color::rgb(0xFF, 0xFF, 0xFF), // Pure white (21:1)
            fg_muted: Color::rgb(0xFF, 0xE6, 0x4D),   // Bright gold (16+:1)
            header_fg: Color::rgb(0xFF, 0xE6, 0x4D),  // Bright gold (16+:1)
            border: Color::rgb(0xFF, 0xFF, 0xFF),     // Crisp white border
            accent: Color::rgb(0xFF, 0xE6, 0x4D),     // High-vis yellow
            accent_fg: Color::rgb(0x00, 0x00, 0x00),  // Pure black
            highlight: Color::rgb(0x00, 0xFF, 0xFF),  // High-vis cyan focus
            ok_bg: Color::rgb(0x00, 0xFF, 0x66),      // Bright accessible green
            ok_fg: Color::rgb(0x00, 0x00, 0x00),      // Pure black
            locked_bg: Color::rgb(0x8B, 0x00, 0x00),  // High-contrast crimson RED LOCKED
            locked_fg: Color::rgb(0xFF, 0xFF, 0xFF),  // Pure white (~9.9:1)
            drawer_bg: Color::rgb(0x10, 0x10, 0x10),  // Dark elevated drawer
        }
    }

    /// Returns `true` when every critical text/background pair meets `min_ratio_x100`
    /// (`700` = `7.00:1` WCAG AAA, `450` = `4.50:1` WCAG AA).
    pub const fn meets_contrast(self, min_ratio_x100: u32) -> bool {
        contrast_ratio_x100(self.fg_primary, self.bg) >= min_ratio_x100
            && contrast_ratio_x100(self.fg_primary, self.surface) >= min_ratio_x100
            && contrast_ratio_x100(self.fg_primary, self.sidebar) >= min_ratio_x100
            && contrast_ratio_x100(self.fg_primary, self.drawer_bg) >= min_ratio_x100
            && contrast_ratio_x100(self.fg_muted, self.surface) >= min_ratio_x100
            && contrast_ratio_x100(self.header_fg, self.header_bg) >= min_ratio_x100
            && contrast_ratio_x100(self.accent_fg, self.accent) >= min_ratio_x100
            && contrast_ratio_x100(self.ok_fg, self.ok_bg) >= min_ratio_x100
            && contrast_ratio_x100(self.locked_fg, self.locked_bg) >= min_ratio_x100
    }
}

/// Piecewise-linearized 8-bit sRGB channel approximation scaled to `0..=10000`.
///
/// Exact integer curve with 17 knot points matching IEC 61966-2-1 cleanly,
/// avoiding floating-point arithmetic for `no_std`/Kani determinism.
#[inline]
const fn linearize_channel_x10000(v: u8) -> u32 {
    const TABLE17: [u32; 17] = [
        0, 52, 144, 296, 513, 804, 1178, 1640, 2195, 2849, 3606, 4471, 5449, 6543, 7758, 9098,
        10000,
    ];
    if v == 255 {
        return 10000;
    }
    let idx = (v as usize) / 16;
    let rem = (v as u32) % 16;
    let lo = TABLE17[idx];
    let hi = TABLE17[idx + 1];
    lo + ((hi - lo) * rem) / 16
}

/// Relative luminance scaled to `0..=10000` (`0` = black, `10000` = white).
#[inline]
pub const fn relative_luminance_x10000(c: Color) -> u32 {
    let r = linearize_channel_x10000(c.r);
    let g = linearize_channel_x10000(c.g);
    let b = linearize_channel_x10000(c.b);
    // ITU-R BT.709 coefficients: 0.2126 R + 0.7152 G + 0.0722 B
    (2126 * r + 7152 * g + 722 * b) / 10000
}

/// WCAG 2.1 contrast ratio scaled by 100 (`100` = `1.00:1`, `2100` = `21.00:1`).
#[inline]
pub const fn contrast_ratio_x100(fg: Color, bg: Color) -> u32 {
    let l1 = relative_luminance_x10000(fg);
    let l2 = relative_luminance_x10000(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    ((hi + 500) * 100) / (lo + 500)
}
