//! Pure-safe scene-graph builder driven directly by [`crate::ctr::state::CtrState`].

use crate::ctr::state::{CtrState, CtrTab};
use crate::ctr_gui::theme::{Argb, Theme};
use crate::oci::ContainerState;

/// Axis-aligned logical-pixel rectangle guaranteed to lie within a surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// Top-level window geometry and HiDPI scale factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuiConfig {
    pub width: u32,
    pub height: u32,
    pub scale: u32,
}

impl GuiConfig {
    /// Clamps logical dimensions and scale factor to sane safe bounds (`1..=3`).
    pub const fn new(width: u32, height: u32, scale: u32) -> Self {
        let w = if width < 240 {
            240
        } else if width > 3840 {
            3840
        } else {
            width
        };
        let h = if height < 160 {
            160
        } else if height > 2160 {
            2160
        } else {
            height
        };
        let s = if scale < 1 {
            1
        } else if scale > 3 {
            3
        } else {
            scale
        };
        Self {
            width: w,
            height: h,
            scale: s,
        }
    }
}

/// Computed top-level regions guaranteed non-overlapping inside `(width, height)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuiLayout {
    pub header: Rect,
    pub tabs: Rect,
    pub body: Rect,
    pub footer: Rect,
}

/// Overflow-free pure layout solver shared by scene generation, hit testing, and Kani.
pub const fn solve_layout(width: u32, height: u32) -> GuiLayout {
    let header_h = if height >= 44 { 44 } else { height };
    let rem1 = height.saturating_sub(header_h);
    let tabs_h = if rem1 >= 32 { 32 } else { rem1 };
    let rem2 = rem1.saturating_sub(tabs_h);
    let footer_h = if rem2 >= 30 { 30 } else { rem2 };
    let body_h = rem2.saturating_sub(footer_h);

    GuiLayout {
        header: Rect {
            x: 0,
            y: 0,
            w: width,
            h: header_h,
        },
        tabs: Rect {
            x: 0,
            y: header_h,
            w: width,
            h: tabs_h,
        },
        body: Rect {
            x: 0,
            y: header_h.saturating_add(tabs_h),
            w: width,
            h: body_h,
        },
        footer: Rect {
            x: 0,
            y: header_h.saturating_add(tabs_h).saturating_add(body_h),
            w: width,
            h: footer_h,
        },
    }
}

/// Maps a logical pointer coordinate `(x, y)` to a tab button, if inside the tab bar.
pub const fn hit_test_tab(cfg: &GuiConfig, x: u32, y: u32) -> Option<CtrTab> {
    let layout = solve_layout(cfg.width, cfg.height);
    if layout.tabs.h == 0 || layout.tabs.w < 4 {
        return None;
    }
    if y < layout.tabs.y || y >= layout.tabs.y.saturating_add(layout.tabs.h) {
        return None;
    }
    if x >= layout.tabs.w {
        return None;
    }
    let tab_w = layout.tabs.w / 4;
    if tab_w == 0 {
        return None;
    }
    let idx = x / tab_w;
    match idx {
        0 => Some(CtrTab::Containers),
        1 => Some(CtrTab::Leases),
        2 => Some(CtrTab::Gpus),
        3 => Some(CtrTab::Spec),
        _ => Some(CtrTab::Spec),
    }
}

/// Single drawable primitive in a deterministic GUI scene graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneNode {
    pub rect: Rect,
    pub fill: Argb,
    pub border: Option<Argb>,
    pub text: Option<String>,
    pub text_color: Argb,
}

/// Complete scene frame ready for software or GPU/Wayland submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiFrame {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub active_tab: CtrTab,
    pub confirm_modal_open: bool,
    pub nodes: Vec<SceneNode>,
}

/// Builds a deterministic scene graph from the shared [`CtrState`].
pub fn build_scene(state: &CtrState, cfg: &GuiConfig, theme: &Theme) -> GuiFrame {
    let layout = solve_layout(cfg.width, cfg.height);
    let mut nodes = Vec::new();

    // Header banner.
    let mode_tag = if state.preview_mode {
        "PREVIEW"
    } else {
        "LIVE"
    };
    nodes.push(SceneNode {
        rect: layout.header,
        fill: theme.header_bg,
        border: Some(theme.gold),
        text: Some(format!("Elysia Container Console ({mode_tag})")),
        text_color: Argb::rgb(0xFF, 0xFF, 0xFF),
    });

    // Tab bar (4 tabs).
    let tab_w = (layout.tabs.w / 4).max(1);
    for tab in CtrTab::ALL {
        let idx = tab.index() as u32;
        let x = idx.saturating_mul(tab_w);
        let w = if idx == 3 {
            layout.tabs.w.saturating_sub(x)
        } else {
            tab_w
        };
        let active = state.tab == tab;
        nodes.push(SceneNode {
            rect: Rect {
                x,
                y: layout.tabs.y,
                w,
                h: layout.tabs.h,
            },
            fill: if active {
                theme.tab_active_bg
            } else {
                theme.tab_inactive_bg
            },
            border: Some(if active { theme.accent } else { theme.border }),
            text: Some(tab.title().to_string()),
            text_color: theme.text_primary,
        });
    }

    // Body background.
    nodes.push(SceneNode {
        rect: layout.body,
        fill: theme.window_bg,
        border: None,
        text: None,
        text_color: theme.text_primary,
    });

    // Active tab content cards.
    let pad = 12u32;
    let row_h = 44u32;
    let inner_w = layout.body.w.saturating_sub(pad * 2);
    let mut cur_y = layout.body.y.saturating_add(pad);
    let body_end = layout.body.y.saturating_add(layout.body.h);

    match state.tab {
        CtrTab::Containers => {
            for (idx, rec) in state.snapshot.containers.iter().enumerate() {
                if cur_y.saturating_add(row_h) > body_end {
                    break;
                }
                let selected = idx == state.selected_container;
                let badge = match rec.state {
                    ContainerState::Running => theme.status_ok,
                    ContainerState::Stopped => theme.status_warn,
                    ContainerState::Deleted => theme.status_err,
                    _ => theme.accent,
                };
                nodes.push(SceneNode {
                    rect: Rect {
                        x: pad,
                        y: cur_y,
                        w: inner_w,
                        h: row_h - 6,
                    },
                    fill: theme.surface_bg,
                    border: Some(if selected { badge } else { theme.border }),
                    text: Some(format!(
                        "{}  [{}]  tier={}  leases={}  gpus={}",
                        rec.spec.id,
                        rec.state.as_str(),
                        rec.spec.tier.as_str(),
                        rec.held_leases.len(),
                        rec.held_gpus.len()
                    )),
                    text_color: theme.text_primary,
                });
                cur_y = cur_y.saturating_add(row_h);
            }
        }
        CtrTab::Leases => {
            for (idx, lease) in state.snapshot.leases.iter().enumerate() {
                if cur_y.saturating_add(row_h) > body_end {
                    break;
                }
                let selected = idx == state.selected_lease;
                nodes.push(SceneNode {
                    rect: Rect {
                        x: pad,
                        y: cur_y,
                        w: inner_w,
                        h: row_h - 6,
                    },
                    fill: theme.surface_bg,
                    border: Some(if selected { theme.gold } else { theme.border }),
                    text: Some(format!(
                        "{}  dataset={}  owner={}  quota={}MiB  ephemeral={}",
                        lease.lease_id,
                        lease.dataset,
                        lease.owner_container.as_deref().unwrap_or("unassigned"),
                        lease.quota_mib,
                        lease.ephemeral
                    )),
                    text_color: theme.text_primary,
                });
                cur_y = cur_y.saturating_add(row_h);
            }
        }
        CtrTab::Gpus => {
            for (idx, gpu) in state.snapshot.gpus.iter().enumerate() {
                if cur_y.saturating_add(row_h) > body_end {
                    break;
                }
                let selected = idx == state.selected_gpu;
                nodes.push(SceneNode {
                    rect: Rect {
                        x: pad,
                        y: cur_y,
                        w: inner_w,
                        h: row_h - 6,
                    },
                    fill: theme.surface_bg,
                    border: Some(if selected { theme.accent } else { theme.border }),
                    text: Some(format!(
                        "{}  bdf={}  vram={}/{}MiB  p2p={}  owner={}",
                        gpu.device_id,
                        gpu.bdf,
                        gpu.vram_used_mib,
                        gpu.vram_cap_mib,
                        gpu.p2p_status.as_str(),
                        gpu.owner_container.as_deref().unwrap_or("unassigned")
                    )),
                    text_color: theme.text_primary,
                });
                cur_y = cur_y.saturating_add(row_h);
            }
        }
        CtrTab::Spec => {
            if let Some(rec) = state.snapshot.containers.get(state.selected_container) {
                let lines = [
                    format!("id: {}", rec.spec.id),
                    format!("oci_version: {}", rec.spec.oci_version),
                    format!("tier: {}", rec.spec.tier.as_str()),
                    format!("rootfs: {}", rec.spec.rootfs_path),
                    format!(
                        "zfs_dataset: {}",
                        rec.spec.zfs_dataset.as_deref().unwrap_or("none")
                    ),
                    format!("readonly_rootfs: {}", rec.spec.readonly_rootfs),
                ];
                for line in lines {
                    if cur_y.saturating_add(28) > body_end {
                        break;
                    }
                    nodes.push(SceneNode {
                        rect: Rect {
                            x: pad,
                            y: cur_y,
                            w: inner_w,
                            h: 24,
                        },
                        fill: theme.surface_bg,
                        border: Some(theme.border),
                        text: Some(line),
                        text_color: theme.text_primary,
                    });
                    cur_y = cur_y.saturating_add(28);
                }
            }
        }
    }

    // Confirmation modal (fail-closed delete gate).
    if state.confirm_delete {
        let mw = (layout.body.w / 2).max(160).min(layout.body.w);
        let mh = 80u32.min(layout.body.h);
        let mx = layout.body.w.saturating_sub(mw) / 2;
        let my = layout
            .body
            .y
            .saturating_add(layout.body.h.saturating_sub(mh) / 2);
        nodes.push(SceneNode {
            rect: Rect {
                x: mx,
                y: my,
                w: mw,
                h: mh,
            },
            fill: theme.modal_bg,
            border: Some(theme.status_err),
            text: Some("Confirm delete? Enter/y=confirm  Esc/n=cancel".to_string()),
            text_color: theme.status_err,
        });
    }

    // Footer status line.
    nodes.push(SceneNode {
        rect: layout.footer,
        fill: theme.header_bg,
        border: Some(theme.border),
        text: Some(state.status_line.clone()),
        text_color: theme.gold,
    });

    GuiFrame {
        title: "Elysia Container Console".to_string(),
        width: cfg.width,
        height: cfg.height,
        active_tab: state.tab,
        confirm_modal_open: state.confirm_delete,
        nodes,
    }
}
