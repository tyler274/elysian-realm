//! Elysia crystalline palette and WCAG AAA high-contrast theme for `elysia-ctr-gui`.

/// Packed `ARGB8888` color value compatible with Wayland `WL_SHM_FORMAT_ARGB8888`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argb(pub u32);

impl Argb {
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
    }
}

/// Complete color palette consumed by scene generation and software rasterization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub high_contrast: bool,
    pub window_bg: Argb,
    pub surface_bg: Argb,
    pub header_bg: Argb,
    pub tab_active_bg: Argb,
    pub tab_inactive_bg: Argb,
    pub accent: Argb,
    pub gold: Argb,
    pub border: Argb,
    pub text_primary: Argb,
    pub text_muted: Argb,
    pub status_ok: Argb,
    pub status_warn: Argb,
    pub status_err: Argb,
    pub modal_bg: Argb,
}

impl Theme {
    /// Pearlescent-white / sakura-pink / champagne-gold Elysia crystalline theme.
    pub const fn elysia_crystalline() -> Self {
        Self {
            high_contrast: false,
            window_bg: Argb::rgb(0xF8, 0xF5, 0xF9),
            surface_bg: Argb::rgb(0xFF, 0xFD, 0xFF),
            header_bg: Argb::rgb(0x30, 0x22, 0x3A),
            tab_active_bg: Argb::rgb(0xF2, 0xC6, 0xD8),
            tab_inactive_bg: Argb::rgb(0xEB, 0xE3, 0xEE),
            accent: Argb::rgb(0xD9, 0x6C, 0x9F),
            gold: Argb::rgb(0xC9, 0xA2, 0x5B),
            border: Argb::rgb(0xD6, 0xC8, 0xDC),
            text_primary: Argb::rgb(0x23, 0x1A, 0x2C),
            text_muted: Argb::rgb(0x63, 0x55, 0x6E),
            status_ok: Argb::rgb(0x24, 0x7A, 0x4B),
            status_warn: Argb::rgb(0x9C, 0x6B, 0x14),
            status_err: Argb::rgb(0xA6, 0x26, 0x44),
            modal_bg: Argb::rgb(0xFF, 0xF6, 0xF8),
        }
    }

    /// High-contrast monochrome/gold theme aligned with WCAG AAA legibility targets.
    pub const fn high_contrast() -> Self {
        Self {
            high_contrast: true,
            window_bg: Argb::rgb(0x00, 0x00, 0x00),
            surface_bg: Argb::rgb(0x0E, 0x0E, 0x0E),
            header_bg: Argb::rgb(0x00, 0x00, 0x00),
            tab_active_bg: Argb::rgb(0xFF, 0xD8, 0x4D),
            tab_inactive_bg: Argb::rgb(0x1C, 0x1C, 0x1C),
            accent: Argb::rgb(0xFF, 0xD8, 0x4D),
            gold: Argb::rgb(0xFF, 0xE5, 0x7F),
            border: Argb::rgb(0xFF, 0xFF, 0xFF),
            text_primary: Argb::rgb(0xFF, 0xFF, 0xFF),
            text_muted: Argb::rgb(0xE0, 0xE0, 0xE0),
            status_ok: Argb::rgb(0x6E, 0xFF, 0x9E),
            status_warn: Argb::rgb(0xFF, 0xE0, 0x66),
            status_err: Argb::rgb(0xFF, 0x7A, 0x8A),
            modal_bg: Argb::rgb(0x14, 0x14, 0x14),
        }
    }
}
