//! Terminal UI renderer for the 6-step Elysian-Realm LiveUSB OS installer.
//!
//! Works with both `CrosstermBackend` (interactive TTY) and
//! `ratatui::backend::TestBackend` (deterministic snapshot testing).

use crate::tui::state::{
    CONFIRM_PHRASE, LayoutGeometry, VerifyStatus, WizardState, WizardStep, compute_layout_geometry,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

/// Render the active wizard step into `frame` using overflow-free geometry.
pub fn render(frame: &mut Frame<'_>, state: &WizardState) {
    let area = frame.area();
    let geom = compute_layout_geometry(area.width, area.height);
    if geom.height == 0 || geom.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(geom.header_height),
            Constraint::Length(geom.body_height),
            Constraint::Length(geom.footer_height),
        ])
        .split(area);

    render_header(frame, chunks[0], state, geom);
    if geom.body_height > 0 {
        render_body(frame, chunks[1], state, geom);
    }
    if geom.footer_height > 0 {
        render_footer(frame, chunks[2], state, geom);
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &WizardState, geom: LayoutGeometry) {
    if geom.compact_mode {
        let mode = if state.dry_run { "DRY" } else { "ARM" };
        let line = Line::from(vec![
            Span::styled(
                format!("[{}/6] {}", state.step.number(), state.step.short_title()),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" ({mode})")),
        ]);
        let para = Paragraph::new(line);
        frame.render_widget(para, area);
        return;
    }

    let mut spans = Vec::new();
    for (idx, step) in WizardStep::ALL.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" > ", Style::default().fg(Color::DarkGray)));
        }
        let style = if *step == state.step {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else if step.index() < state.step.index() {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        spans.push(Span::styled(
            format!("{}.{}", step.number(), step.short_title()),
            style,
        ));
    }

    let mode_span = if state.dry_run {
        Span::styled(
            "  [DRY-RUN]",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "  [ARMED]",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    };
    spans.push(mode_span);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(format!(
            " Elysian-Realm Installer — {} ",
            state.step.title()
        ));
    let para = Paragraph::new(Line::from(spans)).block(block);
    frame.render_widget(para, area);
}

fn render_body(frame: &mut Frame<'_>, area: Rect, state: &WizardState, geom: LayoutGeometry) {
    let lines = match state.step {
        WizardStep::Welcome => welcome_lines(state, geom.compact_mode),
        WizardStep::Storage => storage_lines(state, geom.compact_mode),
        WizardStep::Encryption => encryption_lines(state, geom.compact_mode),
        WizardStep::Bootloader => bootloader_lines(state, geom.compact_mode),
        WizardStep::Review => review_lines(state, geom.compact_mode),
        WizardStep::Execute => return render_execute_body(frame, area, state, geom),
    };

    if geom.compact_mode {
        let para = Paragraph::new(lines).wrap(Wrap { trim: true });
        frame.render_widget(para, area);
    } else {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .title(format!(" Step {}/6 ", state.step.number()));
        let para = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
        frame.render_widget(para, area);
    }
}

fn focus_prefix(active: bool) -> &'static str {
    if active { "> " } else { "  " }
}

fn focus_style(active: bool) -> Style {
    if active {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    }
}

fn bool_badge(val: bool) -> &'static str {
    if val { "ON" } else { "OFF" }
}

fn welcome_lines(state: &WizardState, compact: bool) -> Vec<Line<'static>> {
    if compact {
        return vec![
            Line::from(format!("host: {}", state.env.hostname)),
            Line::from(format!(
                "tty: {}/{} hdls:{}",
                bool_badge(state.env.is_tty_stdin),
                bool_badge(state.env.is_tty_stdout),
                bool_badge(state.env.is_headless)
            )),
            Line::from(format!(
                "live:{} oracles:{}",
                bool_badge(state.env.live_usb_mode),
                state.env.oracle_count
            )),
            Line::from("> Enter: Storage"),
        ];
    }

    vec![
        Line::from(Span::styled(
            "Elysian-Realm LiveUSB OS Installer (plan-first, fail-closed)",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "  Host / Arch     : {} ({})",
            state.env.hostname, state.env.arch
        )),
        Line::from(format!(
            "  TTY stdin/out   : {} / {}",
            bool_badge(state.env.is_tty_stdin),
            bool_badge(state.env.is_tty_stdout)
        )),
        Line::from(format!(
            "  Headless mode   : {}",
            bool_badge(state.env.is_headless)
        )),
        Line::from(format!(
            "  LiveUSB session : {}",
            bool_badge(state.env.live_usb_mode)
        )),
        Line::from(format!("  Oracles ready   : {}", state.env.oracle_count)),
        Line::from(""),
        Line::from("Safety defaults:"),
        Line::from("  - Dry-run enabled (no disk writes without explicit confirmation gate)"),
        Line::from("  - Native OpenZFS aes-256-gcm; raw secrets are never stored or echoed"),
        Line::from("  - Tier-0 zswap + Tier-1 encrypted swap; ZVOL swap refused by default"),
        Line::from("  - PhiLia093 bootloader opt-in (enable_sprout = false default)"),
        Line::from(""),
        Line::from(Span::styled(
            "> Continue to Storage Topology (Enter / Tab)",
            focus_style(true),
        )),
    ]
}

fn storage_lines(state: &WizardState, compact: bool) -> Vec<Line<'static>> {
    if compact {
        return vec![
            Line::styled(
                format!(
                    "{}topo: {}",
                    focus_prefix(state.focus_index == 0),
                    state.topology.as_str()
                ),
                focus_style(state.focus_index == 0),
            ),
            Line::styled(
                format!(
                    "{}disks: {} (min {})",
                    focus_prefix(state.focus_index == 1),
                    state.disk_count,
                    state.topology.min_disks()
                ),
                focus_style(state.focus_index == 1),
            ),
            Line::styled(
                format!(
                    "{}bpool: {}",
                    focus_prefix(state.focus_index == 2),
                    bool_badge(state.with_bpool)
                ),
                focus_style(state.focus_index == 2),
            ),
            Line::styled(
                format!(
                    "{}agents: {}",
                    focus_prefix(state.focus_index == 3),
                    bool_badge(state.include_agents)
                ),
                focus_style(state.focus_index == 3),
            ),
            Line::styled(
                format!(
                    "{}img: {}",
                    focus_prefix(state.focus_index == 4),
                    bool_badge(state.allow_image_files)
                ),
                focus_style(state.focus_index == 4),
            ),
        ];
    }

    let disk_ok = state.is_valid_disk_selection();
    let mut lines = vec![
        Line::styled(
            format!(
                "{}rpool topology      : {} (min {} disk(s))",
                focus_prefix(state.focus_index == 0),
                state.topology.as_str(),
                state.topology.min_disks()
            ),
            focus_style(state.focus_index == 0),
        ),
        Line::styled(
            format!(
                "{}Selected disk count : {} {}",
                focus_prefix(state.focus_index == 1),
                state.disk_count,
                if disk_ok { "[OK]" } else { "[MISMATCH]" }
            ),
            focus_style(state.focus_index == 1),
        ),
        Line::styled(
            format!(
                "{}Boot-on-ZFS bpool   : {}",
                focus_prefix(state.focus_index == 2),
                bool_badge(state.with_bpool)
            ),
            focus_style(state.focus_index == 2),
        ),
        Line::styled(
            format!(
                "{}Separate agents pool: {}",
                focus_prefix(state.focus_index == 3),
                bool_badge(state.include_agents)
            ),
            focus_style(state.focus_index == 3),
        ),
        Line::styled(
            format!(
                "{}allow_image_files   : {} (opt-in guard; default OFF)",
                focus_prefix(state.focus_index == 4),
                bool_badge(state.allow_image_files)
            ),
            focus_style(state.focus_index == 4),
        ),
        Line::from(""),
        Line::from("Topology notes: single=1, mirror>=2, raidz1>=3, raidz2>=4, raidz3>=5"),
    ];
    if !disk_ok {
        lines.push(Line::styled(
            "WARNING: Disk count does not satisfy selected topology!",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
    }
    lines
}

fn encryption_lines(state: &WizardState, compact: bool) -> Vec<Line<'static>> {
    if compact {
        return vec![
            Line::styled(
                format!(
                    "{}key: {}",
                    focus_prefix(state.focus_index == 0),
                    state.key_mode.keyformat()
                ),
                focus_style(state.focus_index == 0),
            ),
            Line::styled(
                format!(
                    "{}zswap: {}",
                    focus_prefix(state.focus_index == 1),
                    bool_badge(state.zswap_enabled)
                ),
                focus_style(state.focus_index == 1),
            ),
            Line::styled(
                format!(
                    "{}swap: {}",
                    focus_prefix(state.focus_index == 2),
                    state.swap_backend.as_str()
                ),
                focus_style(state.focus_index == 2),
            ),
            Line::styled(
                format!(
                    "{}zvol: {}",
                    focus_prefix(state.focus_index == 3),
                    bool_badge(state.allow_zvol_swap)
                ),
                focus_style(state.focus_index == 3),
            ),
        ];
    }

    let mut lines = vec![
        Line::styled(
            format!(
                "{}ZFS encryption mode : {}",
                focus_prefix(state.focus_index == 0),
                state.key_mode.display_summary()
            ),
            focus_style(state.focus_index == 0),
        ),
        Line::from(format!("  keylocation       : {}", state.keylocation())),
        Line::from("  secret handling   : [never stored, logged, or echoed in UI]"),
        Line::from(""),
        Line::styled(
            format!(
                "{}Tier-0 zswap        : {} (zstd/zsmalloc, 25%)",
                focus_prefix(state.focus_index == 1),
                bool_badge(state.zswap_enabled)
            ),
            focus_style(state.focus_index == 1),
        ),
        Line::styled(
            format!(
                "{}Tier-1 swap backend : {}",
                focus_prefix(state.focus_index == 2),
                state.swap_backend.as_str()
            ),
            focus_style(state.focus_index == 2),
        ),
        Line::styled(
            format!(
                "{}allow_zvol_swap     : {} (default OFF; deadlock guard)",
                focus_prefix(state.focus_index == 3),
                bool_badge(state.allow_zvol_swap)
            ),
            focus_style(state.focus_index == 3),
        ),
    ];

    if state.swap_backend.is_zvol() {
        let msg = if state.allow_zvol_swap {
            "WARNING: UNSAFE ZVOL swap override active (reclaim deadlock risk)."
        } else {
            "BLOCKED: ZVOL swap is refused by default; switch backend or opt in explicitly."
        };
        lines.push(Line::from(""));
        lines.push(Line::styled(
            msg,
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
    }
    lines
}

fn bootloader_lines(state: &WizardState, compact: bool) -> Vec<Line<'static>> {
    if compact {
        return vec![
            Line::from(format!("prof: {}", state.profile)),
            Line::styled(
                format!(
                    "{}philia093: {}",
                    focus_prefix(state.focus_index == 0),
                    bool_badge(state.enable_sprout)
                ),
                focus_style(state.focus_index == 0),
            ),
            Line::styled(
                format!(
                    "{}zdb: {}",
                    focus_prefix(state.focus_index == 1),
                    bool_badge(state.verify_zdb)
                ),
                focus_style(state.focus_index == 1),
            ),
            Line::styled(
                format!("{}-> Review", focus_prefix(state.focus_index == 2)),
                focus_style(state.focus_index == 2),
            ),
        ];
    }

    vec![
        Line::from(format!("  Hardware profile  : {}", state.profile)),
        Line::from(format!("  Flake target      : {}", state.flake_ref)),
        Line::from(format!("  Mount root        : {}", state.mount_root)),
        Line::from(""),
        Line::styled(
            format!(
                "{}enable_sprout       : {} (PhiLia093 opt-in; default OFF)",
                focus_prefix(state.focus_index == 0),
                bool_badge(state.enable_sprout)
            ),
            focus_style(state.focus_index == 0),
        ),
        Line::styled(
            format!(
                "{}post-install zdb    : {}",
                focus_prefix(state.focus_index == 1),
                bool_badge(state.verify_zdb)
            ),
            focus_style(state.focus_index == 1),
        ),
        Line::from(""),
        Line::styled(
            format!(
                "{}Proceed to Plan Review & Confirmation Gate",
                focus_prefix(state.focus_index == 2)
            ),
            focus_style(state.focus_index == 2),
        ),
    ]
}

fn review_lines(state: &WizardState, compact: bool) -> Vec<Line<'static>> {
    let phrase_ok = state.confirm_phrase_matches();
    let gate_ok = state.can_execute();
    let exec_label = if gate_ok {
        "[Execute Install]"
    } else {
        "[Execute LOCKED]"
    };

    if compact {
        return vec![
            Line::styled(
                format!(
                    "{}dry:{} pf:{}",
                    focus_prefix(state.focus_index == 0),
                    bool_badge(state.dry_run),
                    if state.preflight_ok { "OK" } else { "NO" }
                ),
                focus_style(state.focus_index == 0),
            ),
            Line::styled(
                format!(
                    "{}phr:{} {}",
                    focus_prefix(state.focus_index == 1),
                    if phrase_ok { "OK" } else { "NO" },
                    if state.editing_confirm { "*" } else { "" }
                ),
                focus_style(state.focus_index == 1),
            ),
            Line::styled(
                format!("{}{}", focus_prefix(state.focus_index == 2), exec_label),
                if gate_ok {
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                } else {
                    focus_style(state.focus_index == 2)
                },
            ),
            Line::styled(
                format!("{}Back", focus_prefix(state.focus_index == 3)),
                focus_style(state.focus_index == 3),
            ),
        ];
    }

    let mut lines = vec![
        Line::from(format!(
            "  Plan summary      : profile={} topo={} disks={} bpool={} philia093={} steps={}",
            state.profile,
            state.topology.as_str(),
            state.disk_count,
            bool_badge(state.with_bpool),
            bool_badge(state.enable_sprout),
            state.planned_step_count
        )),
        Line::from(format!(
            "  Encryption / Swap : {} / {} (zswap={}, zvol_override={})",
            state.key_mode.keyformat(),
            state.swap_backend.as_str(),
            bool_badge(state.zswap_enabled),
            bool_badge(state.allow_zvol_swap)
        )),
        Line::from(vec![
            Span::raw("  Preflight checks  : "),
            Span::styled(
                if state.preflight_ok { "PASS" } else { "FAIL" },
                Style::default()
                    .fg(if state.preflight_ok {
                        Color::Green
                    } else {
                        Color::Red
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    for issue in state.preflight_issues() {
        lines.push(Line::styled(
            format!("    - {issue}"),
            Style::default().fg(Color::Red),
        ));
    }

    let edit_hint = if state.editing_confirm {
        " [EDITING]"
    } else {
        ""
    };
    lines.push(Line::from(""));
    lines.push(Line::styled(
        format!(
            "{}Dry-run safety gate : {} (must be OFF to execute)",
            focus_prefix(state.focus_index == 0),
            bool_badge(state.dry_run)
        ),
        focus_style(state.focus_index == 0),
    ));
    lines.push(Line::styled(
        format!(
            "{}Confirm phrase      : [{}]{} ({})",
            focus_prefix(state.focus_index == 1),
            state.confirm_input.as_str(),
            edit_hint,
            if phrase_ok { "MATCHED" } else { "MISMATCH" }
        ),
        focus_style(state.focus_index == 1),
    ));
    lines.push(Line::from(format!(
        "  Expected phrase   : {CONFIRM_PHRASE}"
    )));
    lines.push(Line::from(""));
    lines.push(Line::styled(
        format!("{}{}", focus_prefix(state.focus_index == 2), exec_label),
        if gate_ok && state.focus_index == 2 {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        } else {
            focus_style(state.focus_index == 2)
        },
    ));
    lines.push(Line::styled(
        format!("{}Back to Bootloader", focus_prefix(state.focus_index == 3)),
        focus_style(state.focus_index == 3),
    ));
    lines
}

fn status_color(status: VerifyStatus) -> Color {
    match status {
        VerifyStatus::Pass => Color::Green,
        VerifyStatus::Fail => Color::Red,
        VerifyStatus::Skipped => Color::Yellow,
        VerifyStatus::Pending => Color::Cyan,
    }
}

fn render_execute_body(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &WizardState,
    geom: LayoutGeometry,
) {
    let items: Vec<ListItem<'_>> = if state.execution_log.is_empty() {
        vec![ListItem::new(Line::from(format!(
            "zdb verification: {}",
            state.zdb_status.as_str()
        )))]
    } else {
        state
            .execution_log
            .iter()
            .skip(
                state
                    .focus_index
                    .min(state.execution_log.len().saturating_sub(1)),
            )
            .map(|entry| {
                let badge = Span::styled(
                    format!("[{}] ", entry.status.badge()),
                    Style::default()
                        .fg(status_color(entry.status))
                        .add_modifier(Modifier::BOLD),
                );
                let text = if geom.compact_mode {
                    entry.step.clone()
                } else {
                    format!("{}/{} — {}", entry.phase, entry.step, entry.detail)
                };
                ListItem::new(Line::from(vec![badge, Span::raw(text)]))
            })
            .collect()
    };

    if geom.compact_mode {
        let list = List::new(items);
        frame.render_widget(list, area);
    } else {
        let title = format!(" Execution Log | zdb: {} ", state.zdb_status.badge());
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .title(title);
        let list = List::new(items).block(block);
        frame.render_widget(list, area);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &WizardState, geom: LayoutGeometry) {
    if geom.compact_mode {
        let line = Line::from("Tab/jk Space Ent q");
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let keys = if state.step == WizardStep::Review && state.editing_confirm {
        "Type ERASE-AND-INSTALL | Backspace | Enter: done | Esc: quit"
    } else {
        "Up/Down/j/k: focus | Left/Right/Space: change | Tab/Shift+Tab: step | Enter: select | q/Esc: quit"
    };
    let text = vec![
        Line::styled(state.status_message, Style::default().fg(Color::Cyan)),
        Line::styled(keys, Style::default().fg(Color::DarkGray)),
    ];
    frame.render_widget(Paragraph::new(text), area);
}

/// Renders the wizard together with the optional offline AI assistant overlay.
pub fn render_with_ai(
    frame: &mut Frame<'_>,
    state: &WizardState,
    ai: Option<&crate::tui::ai_assistant::AiAssistantState>,
) {
    render(frame, state);
    let Some(assistant) = ai.filter(|a| a.visible) else {
        return;
    };
    let area = frame.area();
    if area.width < 24 || area.height < 8 {
        return;
    }
    let panel_height = 6u16.min(area.height.saturating_sub(2));
    let panel_width = area.width.saturating_sub(4).max(20);
    let x = area.x + (area.width.saturating_sub(panel_width)) / 2;
    let y = area.y + area.height.saturating_sub(panel_height + 2);
    let rect = Rect::new(x, y, panel_width, panel_height);
    let inner_w = panel_width.saturating_sub(2) as usize;
    let lines: Vec<Line<'_>> = assistant
        .format_panel_lines(inner_w)
        .into_iter()
        .map(Line::from)
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Offline AI Assistant (Qwen4 + Qwen3-TTS + rmcp) ");
    frame.render_widget(ratatui::widgets::Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(block), rect);
}
