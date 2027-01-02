//! Vulkan/software draw-list IR and deterministic ASCII glyph-atlas builder.

use crate::MAX_DRAW_COMMANDS;
use crate::state::{AuthStatus, FocusTarget, GreeterState, HiDpiLayout, LayoutRect};
use crate::theme::{Palette, RgbaColor, ThemeManifest};

/// Maximum placeholder mask bullets rendered in the password box.
pub const MAX_MASK_GLYPHS: usize = 64;
/// Printable ASCII range baked into the built-in glyph atlas (`0x20..=0x7e`).
pub const ATLAS_FIRST_CHAR: u8 = 0x20;
/// Last printable ASCII character baked into the built-in glyph atlas.
pub const ATLAS_LAST_CHAR: u8 = 0x7e;

/// One glyph slot inside a packed texture atlas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlyphAtlasEntry {
    /// Character codepoint.
    pub code: char,
    /// Atlas X offset in pixels.
    pub atlas_x: u16,
    /// Atlas Y offset in pixels.
    pub atlas_y: u16,
    /// Glyph bitmap width in pixels.
    pub width: u16,
    /// Glyph bitmap height in pixels.
    pub height: u16,
    /// Horizontal cursor advance in pixels.
    pub advance: u16,
}

/// Deterministic shelf-packed ASCII glyph atlas metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GlyphAtlas {
    /// Atlas texture width in pixels.
    pub width: u16,
    /// Atlas texture height in pixels.
    pub height: u16,
    /// Font height in pixels.
    pub font_px: u16,
    /// Baked glyph entries sorted by ASCII codepoint.
    pub entries: Vec<GlyphAtlasEntry>,
}

impl GlyphAtlas {
    /// Build a deterministic shelf-packed atlas for printable ASCII (`0x20..=0x7e`).
    #[must_use]
    pub fn build_ascii(font_px: u16) -> Self {
        let clamped = font_px.clamp(8, 72);
        let glyph_w = (clamped / 2).max(5);
        let glyph_h = clamped;
        let pad = 2u16;
        let cell_w = glyph_w.saturating_add(pad);
        let cell_h = glyph_h.saturating_add(pad);
        let cols = 16u16;
        let count = u16::from(ATLAS_LAST_CHAR - ATLAS_FIRST_CHAR + 1);
        let rows = count.div_ceil(cols);
        let atlas_w = cols.saturating_mul(cell_w);
        let atlas_h = rows.saturating_mul(cell_h);

        let mut entries = Vec::with_capacity(usize::from(count));
        for idx in 0..count {
            let col = idx % cols;
            let row = idx / cols;
            let byte = ATLAS_FIRST_CHAR + (idx as u8);
            entries.push(GlyphAtlasEntry {
                code: byte as char,
                atlas_x: col.saturating_mul(cell_w),
                atlas_y: row.saturating_mul(cell_h),
                width: glyph_w,
                height: glyph_h,
                advance: glyph_w.saturating_add(1),
            });
        }
        Self {
            width: atlas_w,
            height: atlas_h,
            font_px: clamped,
            entries,
        }
    }
}

/// Backend-agnostic draw command consumable by Vulkan or a software rasterizer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DrawCommand {
    /// Clear full viewport with `color`.
    Clear {
        /// Fill color.
        color: RgbaColor,
    },
    /// Optional backdrop blur region under a translucent card.
    BlurRegion {
        /// Target rectangle.
        rect: LayoutRect,
        /// Blur radius in pixels.
        radius_px: u16,
    },
    /// Rounded filled rectangle.
    RoundedRect {
        /// Target rectangle.
        rect: LayoutRect,
        /// Corner radius in pixels.
        radius_px: u16,
        /// Fill color.
        color: RgbaColor,
    },
    /// Stroked focus ring highlight around an active control.
    FocusRing {
        /// Target rectangle.
        rect: LayoutRect,
        /// Corner radius in pixels.
        radius_px: u16,
        /// Stroke width in pixels.
        stroke_px: u16,
        /// Ring color.
        color: RgbaColor,
    },
    /// Relative wallpaper image blit inside the viewport.
    ImageBlit {
        /// Target rectangle.
        rect: LayoutRect,
        /// Validated relative asset name inside the theme directory.
        asset: String,
    },
    /// Single-line text run emitted via the glyph atlas.
    GlyphRun {
        /// Anchor rectangle.
        rect: LayoutRect,
        /// Non-sensitive text payload (passwords are always bullet-masked).
        text: String,
        /// Text color.
        color: RgbaColor,
        /// Font size in physical pixels.
        font_px: u16,
    },
}

/// Bounded draw-list emitted for one greeter frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrawList {
    /// Viewport width in pixels.
    pub viewport_w: u32,
    /// Viewport height in pixels.
    pub viewport_h: u32,
    /// Ordered render commands (`len <= MAX_DRAW_COMMANDS`).
    pub commands: Vec<DrawCommand>,
}

impl DrawList {
    /// Push a command only while strictly within [`MAX_DRAW_COMMANDS`].
    pub fn push(&mut self, cmd: DrawCommand) -> bool {
        if self.commands.len() >= MAX_DRAW_COMMANDS {
            return false;
        }
        self.commands.push(cmd);
        true
    }
}

fn push_focus_if(
    list: &mut DrawList,
    active: FocusTarget,
    target: FocusTarget,
    rect: LayoutRect,
    radius_px: u16,
    color: RgbaColor,
) {
    if active == target {
        list.push(DrawCommand::FocusRing {
            rect,
            radius_px,
            stroke_px: 2,
            color,
        });
    }
}

/// Build a deterministic draw list for the current greeter state and layout.
#[must_use]
pub fn build_draw_list(
    state: &GreeterState,
    theme: &ThemeManifest,
    layout: &HiDpiLayout,
) -> DrawList {
    let palette: Palette = if state.high_contrast() {
        Palette::high_contrast()
    } else {
        theme.palette
    };
    let font_px =
        u32::from(theme.font_size_px).saturating_mul(u32::from(layout.scale_percent)) / 100;
    let font_px_u16 = u16::try_from(font_px.clamp(8, 96)).unwrap_or(16);
    let ctrl_radius = (theme.corner_radius_px / 2).min(16);

    let mut list = DrawList {
        viewport_w: layout.viewport_w,
        viewport_h: layout.viewport_h,
        commands: Vec::with_capacity(32),
    };
    list.push(DrawCommand::Clear {
        color: palette.background,
    });
    if let Some(ref asset) = theme.background_image {
        list.push(DrawCommand::ImageBlit {
            rect: LayoutRect {
                x: 0,
                y: 0,
                width: layout.viewport_w,
                height: layout.viewport_h,
            },
            asset: asset.clone(),
        });
    }
    if theme.blur_radius_px > 0 && !state.high_contrast() {
        list.push(DrawCommand::BlurRegion {
            rect: layout.card,
            radius_px: theme.blur_radius_px,
        });
    }
    list.push(DrawCommand::RoundedRect {
        rect: layout.card,
        radius_px: theme.corner_radius_px,
        color: palette.surface,
    });
    list.push(DrawCommand::GlyphRun {
        rect: layout.header,
        text: theme.name.clone(),
        color: palette.accent,
        font_px: font_px_u16.saturating_add(4),
    });

    // User selector
    list.push(DrawCommand::RoundedRect {
        rect: layout.user_box,
        radius_px: ctrl_radius,
        color: palette.input_bg,
    });
    let user_label = state
        .selected_user()
        .map_or("No user", |u| u.display_name.as_str())
        .to_string();
    list.push(DrawCommand::GlyphRun {
        rect: layout.user_box,
        text: user_label,
        color: palette.text,
        font_px: font_px_u16,
    });
    push_focus_if(
        &mut list,
        state.focus(),
        FocusTarget::UserSelector,
        layout.user_box,
        ctrl_radius,
        palette.focus_ring,
    );

    // Password box (strictly masked placeholder bullets; never plaintext).
    list.push(DrawCommand::RoundedRect {
        rect: layout.password_box,
        radius_px: ctrl_radius,
        color: palette.input_bg,
    });
    let mask_count = state.masked_password_len().min(MAX_MASK_GLYPHS);
    let masked = if mask_count == 0 {
        "Password".to_string()
    } else {
        "*".repeat(mask_count)
    };
    let mask_color = if mask_count == 0 {
        palette.text_muted
    } else {
        palette.text
    };
    list.push(DrawCommand::GlyphRun {
        rect: layout.password_box,
        text: masked,
        color: mask_color,
        font_px: font_px_u16,
    });
    push_focus_if(
        &mut list,
        state.focus(),
        FocusTarget::PasswordField,
        layout.password_box,
        ctrl_radius,
        palette.focus_ring,
    );

    // Submit button
    list.push(DrawCommand::RoundedRect {
        rect: layout.submit_btn,
        radius_px: ctrl_radius,
        color: palette.accent,
    });
    list.push(DrawCommand::GlyphRun {
        rect: layout.submit_btn,
        text: "Sign In".to_string(),
        color: palette.background,
        font_px: font_px_u16,
    });
    push_focus_if(
        &mut list,
        state.focus(),
        FocusTarget::SubmitButton,
        layout.submit_btn,
        ctrl_radius,
        palette.focus_ring,
    );

    // Session selector
    list.push(DrawCommand::RoundedRect {
        rect: layout.session_box,
        radius_px: ctrl_radius,
        color: palette.input_bg,
    });
    let session_label = state
        .selected_session()
        .map_or("Default Session", |s| s.label.as_str())
        .to_string();
    list.push(DrawCommand::GlyphRun {
        rect: layout.session_box,
        text: session_label,
        color: palette.text_muted,
        font_px: font_px_u16,
    });
    push_focus_if(
        &mut list,
        state.focus(),
        FocusTarget::SessionSelector,
        layout.session_box,
        ctrl_radius,
        palette.focus_ring,
    );

    // Status line
    let (status_text, status_color) = if !state.status_message().is_empty() {
        let col = match state.auth_status() {
            AuthStatus::Accepted => palette.success,
            AuthStatus::Rejected { .. } | AuthStatus::LockedOut => palette.error,
            _ => palette.text_muted,
        };
        (state.status_message().to_string(), col)
    } else if state.caps_lock() {
        ("Caps Lock is on".to_string(), palette.error)
    } else {
        (String::new(), palette.text_muted)
    };
    if !status_text.is_empty() {
        list.push(DrawCommand::GlyphRun {
            rect: layout.status_line,
            text: status_text,
            color: status_color,
            font_px: font_px_u16.saturating_sub(2).max(8),
        });
    }

    // Power buttons
    for (target, rect, label) in [
        (FocusTarget::PowerSuspend, layout.power_suspend, "Suspend"),
        (FocusTarget::PowerReboot, layout.power_reboot, "Reboot"),
        (
            FocusTarget::PowerPoweroff,
            layout.power_poweroff,
            "Poweroff",
        ),
    ] {
        list.push(DrawCommand::RoundedRect {
            rect,
            radius_px: ctrl_radius,
            color: palette.input_bg,
        });
        list.push(DrawCommand::GlyphRun {
            rect,
            text: label.to_string(),
            color: palette.text,
            font_px: font_px_u16.saturating_sub(2).max(8),
        });
        push_focus_if(
            &mut list,
            state.focus(),
            target,
            rect,
            ctrl_radius,
            palette.focus_ring,
        );
    }

    list
}

/// Validate that a draw list respects [`MAX_DRAW_COMMANDS`] and keeps every
/// geometry command within its viewport bounds.
pub fn verify_draw_list(list: &DrawList) -> Result<(), &'static str> {
    if list.commands.len() > MAX_DRAW_COMMANDS {
        return Err("draw list exceeds MAX_DRAW_COMMANDS");
    }
    for cmd in &list.commands {
        let rect = match cmd {
            DrawCommand::Clear { .. } => continue,
            DrawCommand::BlurRegion { rect, .. }
            | DrawCommand::RoundedRect { rect, .. }
            | DrawCommand::FocusRing { rect, .. }
            | DrawCommand::ImageBlit { rect, .. }
            | DrawCommand::GlyphRun { rect, .. } => *rect,
        };
        if !rect.fits_within(list.viewport_w, list.viewport_h) {
            return Err("draw command exceeds viewport bounds");
        }
    }
    Ok(())
}
