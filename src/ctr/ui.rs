//! `ratatui` renderer for `elysian-ctr tui`.
//!
//! Safely renders at `80x24`, `120x40`, and tiny `24x10` terminals without panicking
//! and never displays raw secret values.

use crate::ctr::state::{CtrState, CtrTab, compute_layout};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Tabs, Wrap};

pub fn render(frame: &mut Frame<'_>, state: &CtrState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let layout = compute_layout(area.width, area.height);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(layout.header_height),
            Constraint::Length(layout.body_height),
            Constraint::Length(layout.footer_height),
        ])
        .split(area);

    render_header(frame, chunks[0], state, layout.compact);
    render_body(frame, chunks[1], state, layout.compact);
    if layout.footer_height > 0 {
        render_footer(frame, chunks[2], state, layout.compact);
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &CtrState, compact: bool) {
    if compact {
        let mode = if state.preview_mode { "PRV" } else { "LIVE" };
        let line = Line::from(format!("elysian-ctr [{mode}] {}", state.tab.title()));
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    let titles: Vec<Line<'_>> = CtrTab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let mode_tag = if state.preview_mode {
        "Elysia Containers (preview)"
    } else {
        "Elysia Containers"
    };
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(mode_tag))
        .select(state.tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn render_body(frame: &mut Frame<'_>, area: Rect, state: &CtrState, compact: bool) {
    let lines = match state.tab {
        CtrTab::Containers => build_container_lines(state),
        CtrTab::Leases => build_lease_lines(state),
        CtrTab::Gpus => build_gpu_lines(state),
        CtrTab::Spec => build_spec_lines(state),
    };
    let title = match state.tab {
        CtrTab::Containers => "Containers (3-tier rootless OCI)",
        CtrTab::Leases => "ZFS DatasetLeases (crash-safe auto-reap)",
        CtrTab::Gpus => "GPU / DMA-BUF / NVMe P2P",
        CtrTab::Spec => "Selected OCI Spec & Events",
    };
    let widget = if compact {
        Paragraph::new(lines).wrap(Wrap { trim: true })
    } else {
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: true })
    };
    frame.render_widget(widget, area);
}

fn build_container_lines(state: &CtrState) -> Vec<Line<'static>> {
    if state.snapshot.containers.is_empty() {
        return vec![Line::from("No containers registered.")];
    }
    let sel = state
        .selected_container
        .min(state.snapshot.containers.len() - 1);
    state
        .snapshot
        .containers
        .iter()
        .enumerate()
        .map(|(idx, rec)| {
            let marker = if idx == sel { ">" } else { " " };
            let pid_str = rec.pid.map_or_else(|| "-".into(), |p| p.to_string());
            let style = if idx == sel {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::from(Span::styled(
                format!(
                    "{marker} {:<16} tier={:<4} state={:<8} pid={:<6} leases={} gpus={}",
                    rec.spec.id,
                    rec.spec.tier.short_label(),
                    rec.state.as_str(),
                    pid_str,
                    rec.held_leases.len(),
                    rec.held_gpus.len()
                ),
                style,
            ))
        })
        .collect()
}

fn build_lease_lines(state: &CtrState) -> Vec<Line<'static>> {
    if state.snapshot.leases.is_empty() {
        return vec![Line::from("No active ZFS DatasetLeases.")];
    }
    let sel = state.selected_lease.min(state.snapshot.leases.len() - 1);
    state
        .snapshot
        .leases
        .iter()
        .enumerate()
        .map(|(idx, l)| {
            let marker = if idx == sel { ">" } else { " " };
            let owner = l.owner_container.as_deref().unwrap_or("-");
            let style = if idx == sel {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::from(Span::styled(
                format!(
                    "{marker} {:<10} ds={:<22} owner={:<12} eph={} reap={} enc={} ref={} {}/{}MiB",
                    l.lease_id,
                    l.dataset,
                    owner,
                    l.ephemeral,
                    l.auto_reap,
                    l.encrypted,
                    l.refcount,
                    l.used_mib,
                    l.quota_mib
                ),
                style,
            ))
        })
        .collect()
}

fn build_gpu_lines(state: &CtrState) -> Vec<Line<'static>> {
    if state.snapshot.gpus.is_empty() {
        return vec![Line::from("No GPU/DMA-BUF attachments.")];
    }
    let sel = state.selected_gpu.min(state.snapshot.gpus.len() - 1);
    state
        .snapshot
        .gpus
        .iter()
        .enumerate()
        .map(|(idx, g)| {
            let marker = if idx == sel { ">" } else { " " };
            let owner = g.owner_container.as_deref().unwrap_or("-");
            let p2p = g.nvme_p2p_target.as_deref().unwrap_or("-");
            let style = if idx == sel {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::from(Span::styled(
                format!(
                    "{marker} {:<5} {} {:<16} owner={:<11} vram={}/{}MiB acs={} iommu={} dmabuf={} nvme={} ({})",
                    g.device_id,
                    g.bdf,
                    g.model,
                    owner,
                    g.vram_used_mib,
                    g.vram_cap_mib,
                    g.acs_enabled,
                    g.iommu_strict,
                    g.dmabuf_handles,
                    p2p,
                    g.p2p_status.as_str()
                ),
                style,
            ))
        })
        .collect()
}

fn build_spec_lines(state: &CtrState) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(rec) = state.snapshot.containers.get(state.selected_container) {
        lines.push(Line::from(format!(
            "id={} ociVersion={} tier={} state={}",
            rec.spec.id,
            rec.spec.oci_version,
            rec.spec.tier.as_str(),
            rec.state.as_str()
        )));
        lines.push(Line::from(format!(
            "bundle={} rootfs={} ro={} no_new_priv={}",
            rec.spec.bundle_path,
            rec.spec.rootfs_path,
            rec.spec.readonly_rootfs,
            rec.spec.no_new_privileges
        )));
        lines.push(Line::from(format!(
            "uid_map={} gid_map={} env_keys=[{}] (values redacted)",
            rec.spec.uid_map_count,
            rec.spec.gid_map_count,
            rec.spec.env_keys.join(",")
        )));
        lines.push(Line::from(format!(
            "zfs_dataset={} gpu_bdf={}",
            rec.spec.zfs_dataset.as_deref().unwrap_or("-"),
            rec.spec.gpu_bdf.as_deref().unwrap_or("-")
        )));
    } else {
        lines.push(Line::from("No container selected."));
    }
    lines.push(Line::from("--- Events ---"));
    for ev in state.event_log.iter().rev().take(6) {
        lines.push(Line::from(format!("  {ev}")));
    }
    lines
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &CtrState, compact: bool) {
    let text = if compact {
        Line::from(state.status_line.clone())
    } else {
        let keys = "Tab/1-4:views  j/k:move  s:start/stop  d:delete  q:quit";
        Line::from(format!("{keys} | {}", state.status_line))
    };
    let footer = if compact {
        Paragraph::new(text)
    } else {
        Paragraph::new(text).block(Block::default().borders(Borders::TOP))
    };
    frame.render_widget(footer, area);
}
