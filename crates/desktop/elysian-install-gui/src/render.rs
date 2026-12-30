//! Deterministic SVG, RGB PPM (`P6`), TUI (`80x24` / `120x40`), and JSON
//! manifest renderers for headless VM UX verification (`DAB-683`).

use std::fmt::Write as _;

use crate::layout::{ControlId, Layout, Rect, Viewport};
use crate::state::{InstallStep, InstallerState};
use crate::theme::{Color, Palette, ThemeKind, contrast_ratio_x100};

/// Escape XML special characters for safe SVG text and attribute emission.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Deterministic RGB24 pixel framebuffer suitable for binary `P6` PPM export.
pub struct Framebuffer {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Packed `R, G, B` bytes (`width * height * 3`).
    pub pixels: Vec<u8>,
}

impl Framebuffer {
    /// Allocate a framebuffer filled with `bg`.
    pub fn filled(width: u32, height: u32, bg: Color) -> Self {
        let count = (width as usize).saturating_mul(height as usize);
        let mut pixels = Vec::with_capacity(count.saturating_mul(3));
        for _ in 0..count {
            pixels.push(bg.r);
            pixels.push(bg.g);
            pixels.push(bg.b);
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    /// Fill a bounds-checked rectangle with `color`.
    pub fn fill_rect(&mut self, rect: Rect, color: Color) {
        let x0 = rect.x.min(self.width);
        let y0 = rect.y.min(self.height);
        let x1 = rect.x.saturating_add(rect.w).min(self.width);
        let y1 = rect.y.saturating_add(rect.h).min(self.height);
        for y in y0..y1 {
            let row_start = (y as usize) * (self.width as usize) * 3;
            for x in x0..x1 {
                let off = row_start + (x as usize) * 3;
                if off + 2 < self.pixels.len() {
                    self.pixels[off] = color.r;
                    self.pixels[off + 1] = color.g;
                    self.pixels[off + 2] = color.b;
                }
            }
        }
    }

    /// Draw a 1px/scaled border around `rect`.
    pub fn stroke_rect(&mut self, rect: Rect, color: Color, thickness: u32) {
        let t = thickness.max(1);
        self.fill_rect(Rect::new(rect.x, rect.y, rect.w, t), color);
        self.fill_rect(
            Rect::new(rect.x, rect.y + rect.h.saturating_sub(t), rect.w, t),
            color,
        );
        self.fill_rect(Rect::new(rect.x, rect.y, t, rect.h), color);
        self.fill_rect(
            Rect::new(rect.x + rect.w.saturating_sub(t), rect.y, t, rect.h),
            color,
        );
    }

    /// Encode as binary Netpbm `P6` PPM bytes.
    pub fn to_ppm_bytes(&self) -> Vec<u8> {
        let header = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(header.len() + self.pixels.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.pixels);
        out
    }
}

/// Render a deterministic RGB24 PPM preview frame for `state` at `viewport`.
pub fn render_ppm_framebuffer(state: &InstallerState, viewport: Viewport) -> Framebuffer {
    let pal = Palette::for_kind(state.theme);
    let layout = Layout::compute(viewport, state.step, state.assistant_open);
    let scale = viewport.font_scale();
    let mut fb = Framebuffer::filled(viewport.width, viewport.height, pal.bg);

    fb.fill_rect(layout.header, pal.header_bg);
    fb.fill_rect(
        Rect::new(
            0,
            layout.header.h.saturating_sub(scale * 2),
            layout.header.w,
            scale * 2,
        ),
        pal.accent,
    );
    fb.fill_rect(layout.sidebar, pal.sidebar);
    fb.fill_rect(layout.body, pal.surface);
    fb.fill_rect(layout.footer, pal.sidebar);
    fb.stroke_rect(layout.footer, pal.border, scale);

    // Highlight active step indicator on sidebar.
    let rail_h = layout.sidebar.h / 6;
    let active_y = layout.sidebar.y + (state.step.number() as u32 - 1) * rail_h;
    fb.fill_rect(
        Rect::new(layout.sidebar.x, active_y, layout.sidebar.w, rail_h),
        pal.accent,
    );

    if let Some(dr) = layout.drawer {
        fb.fill_rect(dr, pal.drawer_bg);
        fb.stroke_rect(dr, pal.highlight, scale);
    }

    for (i, ctrl) in layout.active_controls().enumerate() {
        let fill = match ctrl.id {
            ControlId::DiskSlot(idx) if idx < state.disks.len() && state.disks[idx].is_locked() => {
                pal.locked_bg
            }
            ControlId::DiskSlot(idx) if state.selected_disk == Some(idx) => pal.ok_bg,
            ControlId::ConfirmInstall if state.can_confirm_install() => pal.ok_bg,
            ControlId::Next => pal.accent,
            _ => pal.surface,
        };
        fb.fill_rect(ctrl.rect, fill);
        let border_col = if i == state.focus_index {
            pal.highlight
        } else {
            pal.border
        };
        fb.stroke_rect(
            ctrl.rect,
            border_col,
            if i == state.focus_index {
                scale * 2
            } else {
                scale
            },
        );
    }

    fb
}

/// Render a semantic SVG frame capturing exact HiDPI geometry, palette colors,
/// **RED LOCKED** ZPool badges, and `data-*` metadata for automated UX audits.
pub fn render_svg(state: &InstallerState, viewport: Viewport) -> String {
    let pal = Palette::for_kind(state.theme);
    let layout = Layout::compute(viewport, state.step, state.assistant_open);
    let fs_base = 14u32 * viewport.font_scale();
    let pad = (viewport.width / 64).max(8);
    let theme_name = match state.theme {
        ThemeKind::Elysia => "elysia",
        ThemeKind::HighContrastAaa => "high-contrast-aaa",
    };

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\" data-step=\"{}\" data-theme=\"{}\" data-scale=\"{}\" data-tts=\"{}\" data-drawer=\"{}\" data-locked-refusals=\"{}\">",
        viewport.width,
        viewport.height,
        viewport.width,
        viewport.height,
        state.step.number(),
        theme_name,
        viewport.scale,
        state.tts_enabled,
        state.assistant_open,
        state.locked_refusal_count,
    );

    // Background and structural regions.
    let _ = writeln!(
        out,
        "  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"{}\"/>",
        viewport.width,
        viewport.height,
        pal.bg.to_hex_string()
    );
    let _ = writeln!(
        out,
        "  <rect data-region=\"header\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"/>",
        layout.header.x,
        layout.header.y,
        layout.header.w,
        layout.header.h,
        pal.header_bg.to_hex_string()
    );
    let _ = writeln!(
        out,
        "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\" font-weight=\"bold\">{}</text>",
        pad,
        layout.header.h / 2 + fs_base / 3,
        pal.header_fg.to_hex_string(),
        fs_base,
        xml_escape(state.step.title()),
    );
    let _ = writeln!(
        out,
        "  <rect data-region=\"sidebar\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\"/>",
        layout.sidebar.x,
        layout.sidebar.y,
        layout.sidebar.w,
        layout.sidebar.h,
        pal.sidebar.to_hex_string(),
        pal.border.to_hex_string()
    );

    // 6-step navigation rail.
    let rail_h = layout.sidebar.h / 6;
    for step in InstallStep::ALL {
        let y = layout.sidebar.y + (step.number() as u32 - 1) * rail_h;
        let active = step == state.step;
        let bg = if active { pal.accent } else { pal.sidebar };
        let fg = if active {
            pal.accent_fg
        } else {
            pal.fg_primary
        };
        let _ = writeln!(
            out,
            "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"/>",
            layout.sidebar.x,
            y,
            layout.sidebar.w,
            rail_h,
            bg.to_hex_string()
        );
        let _ = writeln!(
            out,
            "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
            layout.sidebar.x + pad,
            y + rail_h / 2 + fs_base / 3,
            fg.to_hex_string(),
            (fs_base * 8) / 10,
            xml_escape(step.label()),
        );
    }

    // Body surface + status banner.
    let _ = writeln!(
        out,
        "  <rect data-region=\"body\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\"/>",
        layout.body.x,
        layout.body.y,
        layout.body.w,
        layout.body.h,
        pal.surface.to_hex_string(),
        pal.border.to_hex_string()
    );
    let _ = writeln!(
        out,
        "  <text data-banner=\"true\" x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
        layout.body.x + pad,
        layout.body.y + pad + fs_base,
        pal.fg_muted.to_hex_string(),
        (fs_base * 8) / 10,
        xml_escape(state.status_banner),
    );

    // Step-specific semantic content.
    let body_text_x = layout.body.x + pad;
    let body_text_y = layout.body.y + pad + (layout.body.h / 4);
    let body_fs = (fs_base * 8) / 10;
    match state.step {
        InstallStep::Welcome => {
            let contrast_label = if matches!(state.theme, ThemeKind::HighContrastAaa) {
                "Contrast: WCAG AAA High-Contrast [ON]"
            } else {
                "Contrast: Elysia Crystalline (toggle AAA)"
            };
            let tts_label = if state.tts_enabled {
                "Qwen3-TTS Voice Narration [ON]"
            } else {
                "Qwen3-TTS Voice Narration [OFF]"
            };
            for ctrl in layout.active_controls() {
                let text = match ctrl.id {
                    ControlId::ToggleContrast => Some(contrast_label),
                    ControlId::ToggleTts => Some(tts_label),
                    _ => None,
                };
                if let Some(label) = text {
                    write_control_svg(
                        &mut out,
                        ctrl.id,
                        ctrl.rect,
                        label,
                        false,
                        pal.surface,
                        pal.fg_primary,
                        pal.border,
                        body_fs,
                    );
                }
            }
        }
        InstallStep::DiskSafety => {
            for ctrl in layout.active_controls() {
                if let ControlId::DiskSlot(idx) = ctrl.id
                    && let Some(disk) = state.disks.get(idx)
                {
                    let (bg, fg, badge, desc) = if let Some(zp) = disk.existing_zpool {
                        (
                            pal.locked_bg,
                            pal.locked_fg,
                            "RED LOCKED",
                            format!(
                                "{} {} ({}, {} features, RO inspect only)",
                                disk.name, disk.capacity, zp.name, zp.features.active_count
                            ),
                        )
                    } else {
                        let sel = if state.selected_disk == Some(idx) {
                            "SELECTED"
                        } else {
                            "SCRATCH"
                        };
                        (
                            if state.selected_disk == Some(idx) {
                                pal.ok_bg
                            } else {
                                pal.surface
                            },
                            if state.selected_disk == Some(idx) {
                                pal.ok_fg
                            } else {
                                pal.fg_primary
                            },
                            sel,
                            format!("{} {} ({})", disk.name, disk.capacity, disk.serial),
                        )
                    };
                    let _ = writeln!(
                        out,
                        "  <rect data-control=\"{}\" data-locked=\"{}\" data-badge=\"{}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"2\"/>",
                        ctrl.id.slug(),
                        disk.is_locked(),
                        badge,
                        ctrl.rect.x,
                        ctrl.rect.y,
                        ctrl.rect.w,
                        ctrl.rect.h,
                        bg.to_hex_string(),
                        pal.border.to_hex_string(),
                    );
                    let _ = writeln!(
                        out,
                        "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\" font-weight=\"bold\">[{}] {}</text>",
                        ctrl.rect.x + pad,
                        ctrl.rect.y + ctrl.rect.h / 2 + body_fs / 3,
                        fg.to_hex_string(),
                        body_fs,
                        badge,
                        xml_escape(&desc),
                    );
                }
            }
        }
        InstallStep::Encryption => {
            for ctrl in layout.active_controls() {
                if matches!(ctrl.id, ControlId::CycleEncryption) {
                    let lbl = format!("Mode: {}", state.encryption.label());
                    write_control_svg(
                        &mut out,
                        ctrl.id,
                        ctrl.rect,
                        &lbl,
                        false,
                        pal.surface,
                        pal.fg_primary,
                        pal.border,
                        body_fs,
                    );
                }
            }
            let mask_str = if state.passphrase_len() > 0 {
                "*".repeat(state.passphrase_len().min(24))
            } else {
                "(not entered)".to_string()
            };
            let _ = writeln!(
                out,
                "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">Passphrase: {} (match={})</text>",
                body_text_x,
                body_text_y + body_fs * 3,
                pal.fg_primary.to_hex_string(),
                body_fs,
                xml_escape(&mask_str),
                state.passphrase_matches,
            );
        }
        InstallStep::LayoutPlan => {
            let lines = [
                "+ pool: elysia-scratch (ashift=12, autotrim=on, compression=zstd)",
                "+ dataset: elysia-scratch/nixos/root (encryption=aes-256-gcm)",
                "~ protected: agents (18 features) RED LOCKED — untouched",
                "~ protected: rpool (19 features, 2-way mirror) RED LOCKED — untouched",
            ];
            for (i, line) in lines.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
                    body_text_x,
                    body_text_y + (i as u32) * (body_fs + 10),
                    pal.fg_primary.to_hex_string(),
                    body_fs,
                    xml_escape(line),
                );
            }
        }
        InstallStep::Assistant => {
            let lines = [
                "Offline Qwen4 / Qwen3-TTS Assistant (no network required)",
                "Grounded in local NixOS/Elysia option index.",
                "Live ZPools (agents, rpool) are locked read-only by policy.",
            ];
            for (i, line) in lines.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
                    body_text_x,
                    body_text_y + (i as u32) * (body_fs + 10),
                    pal.fg_primary.to_hex_string(),
                    body_fs,
                    xml_escape(line),
                );
            }
        }
        InstallStep::ConfirmSummary => {
            let target = state
                .selected_disk
                .and_then(|i| state.disks.get(i))
                .map_or("NONE", |d| d.name);
            let lines = [
                format!("Target scratch disk: {target}"),
                format!("Encryption: {}", state.encryption.label()),
                format!("Serial acknowledged: {}", state.confirm_serial_ack),
                format!("Ready to confirm dry-run: {}", state.can_confirm_install()),
                format!("Dry-run committed: {}", state.committed_dry_run),
            ];
            for (i, line) in lines.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
                    body_text_x,
                    body_text_y + (i as u32) * (body_fs + 10),
                    pal.fg_primary.to_hex_string(),
                    body_fs,
                    xml_escape(line),
                );
            }
        }
    }

    // Optional right-hand assistant drawer.
    if let Some(dr) = layout.drawer {
        let _ = writeln!(
            out,
            "  <rect data-region=\"drawer\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"2\"/>",
            dr.x,
            dr.y,
            dr.w,
            dr.h,
            pal.drawer_bg.to_hex_string(),
            pal.highlight.to_hex_string(),
        );
        let _ = writeln!(
            out,
            "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">Qwen4 Offline Assistant</text>",
            dr.x + pad,
            dr.y + pad + body_fs,
            pal.fg_primary.to_hex_string(),
            body_fs,
        );
    }

    // Footer + navigation controls.
    let _ = writeln!(
        out,
        "  <rect data-region=\"footer\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\"/>",
        layout.footer.x,
        layout.footer.y,
        layout.footer.w,
        layout.footer.h,
        pal.sidebar.to_hex_string(),
        pal.border.to_hex_string()
    );
    for (i, ctrl) in layout.active_controls().enumerate() {
        let (lbl, bg, fg) = match ctrl.id {
            ControlId::Back => ("Back", pal.surface, pal.fg_primary),
            ControlId::ToggleAssistant => ("Assistant", pal.surface, pal.fg_primary),
            ControlId::Next => ("Next", pal.accent, pal.accent_fg),
            ControlId::ConfirmInstall => {
                if state.can_confirm_install() {
                    ("Confirm", pal.ok_bg, pal.ok_fg)
                } else {
                    ("Locked", pal.locked_bg, pal.locked_fg)
                }
            }
            _ => continue,
        };
        let border = if i == state.focus_index {
            pal.highlight
        } else {
            pal.border
        };
        write_control_svg(
            &mut out,
            ctrl.id,
            ctrl.rect,
            lbl,
            i == state.focus_index,
            bg,
            fg,
            border,
            body_fs,
        );
    }

    let _ = writeln!(out, "</svg>");
    out
}

#[allow(clippy::too_many_arguments)]
fn write_control_svg(
    out: &mut String,
    id: ControlId,
    rect: Rect,
    label: &str,
    focused: bool,
    bg: Color,
    fg: Color,
    border: Color,
    font_size: u32,
) {
    let sw = if focused { 3 } else { 1 };
    let _ = writeln!(
        out,
        "  <rect data-control=\"{}\" data-focused=\"{}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{}\"/>",
        id.slug(),
        focused,
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        bg.to_hex_string(),
        border.to_hex_string(),
        sw,
    );
    let _ = writeln!(
        out,
        "  <text x=\"{}\" y=\"{}\" fill=\"{}\" font-family=\"monospace\" font-size=\"{}\">{}</text>",
        rect.x + 10,
        rect.y + rect.h / 2 + font_size / 3,
        fg.to_hex_string(),
        font_size,
        xml_escape(label),
    );
}

/// Render a fixed-width deterministic TUI text frame (`cols` × `rows`, e.g.
/// `80x24` or `120x40`) guaranteed to never exceed `cols` characters per line.
pub fn render_tui_frame(state: &InstallerState, cols: usize, rows: usize) -> String {
    let w = cols.max(40);
    let h = rows.max(12);
    let mut lines: Vec<String> = Vec::with_capacity(h);

    let fit = |s: &str| -> String {
        let mut out: String = s.chars().take(w).collect();
        while out.chars().count() < w {
            out.push(' ');
        }
        out
    };

    let sep = "=".repeat(w);
    lines.push(fit(&format!(
        "Elysia Installer [Step {}/6] {}",
        state.step.number(),
        state.step.title()
    )));
    lines.push(sep.clone());
    lines.push(fit(state.status_banner));
    lines.push("-".repeat(w));

    match state.step {
        InstallStep::Welcome => {
            lines.push(fit(&format!("Theme: {:?}", state.theme)));
            lines.push(fit(&format!("Qwen3-TTS enabled: {}", state.tts_enabled)));
        }
        InstallStep::DiskSafety => {
            for disk in &state.disks {
                if let Some(zp) = disk.existing_zpool {
                    lines.push(fit(&format!(
                        "[RED LOCKED] {} {} ({}, {} features)",
                        disk.name, disk.capacity, zp.name, zp.features.active_count
                    )));
                } else {
                    lines.push(fit(&format!(
                        "[SCRATCH] {} {} ({})",
                        disk.name, disk.capacity, disk.serial
                    )));
                }
            }
        }
        InstallStep::Encryption => {
            lines.push(fit(&format!("Encryption: {}", state.encryption.label())));
            lines.push(fit(&format!(
                "Passphrase match: {}",
                state.passphrase_matches
            )));
        }
        InstallStep::LayoutPlan => {
            lines.push(fit("ashift=12 autotrim=on compression=zstd"));
            lines.push(fit("agents (18f) & rpool (19f) RED LOCKED"));
        }
        InstallStep::Assistant => {
            lines.push(fit("Offline Qwen4 / Qwen3-TTS assistant active."));
        }
        InstallStep::ConfirmSummary => {
            lines.push(fit(&format!(
                "Can confirm dry-run: {}",
                state.can_confirm_install()
            )));
            lines.push(fit(&format!(
                "Committed dry-run: {}",
                state.committed_dry_run
            )));
        }
    }

    while lines.len() + 2 < h {
        lines.push(" ".repeat(w));
    }
    lines.push(sep);
    lines.push(fit(
        "[Tab] Focus [Enter] Act [Alt+A] AAA [Alt+D] AI [Esc] Back",
    ));
    lines.truncate(h);
    lines.join("\n")
}

/// Emit a deterministic JSON summary record for one rendered capture frame.
pub fn render_frame_metadata_json(
    state: &InstallerState,
    viewport: Viewport,
    svg_file: &str,
    ppm_file: &str,
) -> String {
    let pal = Palette::for_kind(state.theme);
    let layout = Layout::compute(viewport, state.step, state.assistant_open);
    let min_contrast_x100 = [
        contrast_ratio_x100(pal.fg_primary, pal.bg),
        contrast_ratio_x100(pal.fg_primary, pal.surface),
        contrast_ratio_x100(pal.fg_primary, pal.sidebar),
        contrast_ratio_x100(pal.fg_muted, pal.surface),
        contrast_ratio_x100(pal.header_fg, pal.header_bg),
        contrast_ratio_x100(pal.accent_fg, pal.accent),
        contrast_ratio_x100(pal.ok_fg, pal.ok_bg),
        contrast_ratio_x100(pal.locked_fg, pal.locked_bg),
    ]
    .into_iter()
    .min()
    .unwrap_or(0);

    let locked_count = state.disks.iter().filter(|d| d.is_locked()).count();
    let controls_json: Vec<String> = layout
        .active_controls()
        .map(|c| {
            format!(
                "{{\"id\":\"{}\",\"x\":{},\"y\":{},\"w\":{},\"h\":{}}}",
                c.id.slug(),
                c.rect.x,
                c.rect.y,
                c.rect.w,
                c.rect.h
            )
        })
        .collect();

    format!(
        "{{\"step\":{},\"step_label\":\"{}\",\"theme\":\"{}\",\"width\":{},\"height\":{},\"scale\":{},\"layout_valid\":{},\"min_contrast_x100\":{},\"locked_zpool_count\":{},\"locked_refusals\":{},\"can_confirm\":{},\"svg\":\"{}\",\"ppm\":\"{}\",\"controls\":[{}]}}",
        state.step.number(),
        state.step.label(),
        match state.theme {
            ThemeKind::Elysia => "elysia",
            ThemeKind::HighContrastAaa => "high-contrast-aaa",
        },
        viewport.width,
        viewport.height,
        viewport.scale,
        layout.is_valid(),
        min_contrast_x100,
        locked_count,
        state.locked_refusal_count,
        state.can_confirm_install(),
        svg_file,
        ppm_file,
        controls_json.join(","),
    )
}
