//! Interactive `ratatui` container, ZFS `DatasetLease`, and GPU/P2P inspector
//! (`elysian-realm ctr tui` / `elysian-ctr tui`).

#[cfg(kani)]
pub mod kani_proofs;
pub mod state;
pub mod ui;

use crate::ctr::state::{CtrKey, CtrState};
use crate::tui::TerminalGuard;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use std::io::{self, IsTerminal};
use std::time::Duration;

/// Check whether launching the interactive container TUI is permitted.
///
/// Fails closed when `--json` is requested or when stdin/stdout are not TTYs.
pub fn check_ctr_tui_tty(
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    force_json: bool,
) -> Result<(), String> {
    if force_json {
        return Err(
            "cannot launch `elysian-ctr tui` with --json (use `elysian-realm ctr list --json`)"
                .into(),
        );
    }
    if !stdin_is_tty || !stdout_is_tty {
        return Err(
            "interactive `elysian-ctr tui` requires TTY stdin and stdout (use `elysian-realm ctr list` for non-interactive mode)"
                .into(),
        );
    }
    Ok(())
}

pub fn check_ctr_tui_tty_from_env(force_json: bool) -> Result<(), String> {
    check_ctr_tui_tty(
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
        force_json,
    )
}

fn translate_key(ev: KeyEvent) -> Option<CtrKey> {
    if ev.kind != KeyEventKind::Press {
        return None;
    }
    match ev.code {
        KeyCode::Tab => Some(CtrKey::Tab),
        KeyCode::BackTab => Some(CtrKey::BackTab),
        KeyCode::Up => Some(CtrKey::Up),
        KeyCode::Down => Some(CtrKey::Down),
        KeyCode::Enter => Some(CtrKey::Enter),
        KeyCode::Esc => Some(CtrKey::Esc),
        KeyCode::Delete => Some(CtrKey::Delete),
        KeyCode::Char(c) => Some(CtrKey::Char(c)),
        _ => None,
    }
}

/// Run the interactive `elysian-ctr tui` loop with RAII terminal restoration.
pub fn run_ctr_tui(mut state: CtrState, force_json: bool) -> Result<(), String> {
    check_ctr_tui_tty_from_env(force_json)?;
    let mut guard = TerminalGuard::enter()?;
    while !state.should_quit {
        guard
            .terminal_mut()
            .draw(|frame| ui::render(frame, &state))
            .map_err(|e| format!("draw frame: {e}"))?;
        if event::poll(Duration::from_millis(100)).map_err(|e| format!("poll event: {e}"))?
            && let Event::Key(key) = event::read().map_err(|e| format!("read event: {e}"))?
            && let Some(mapped) = translate_key(key)
        {
            state.handle_key(mapped);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctr::state::CtrTab;
    use crate::oci::ContainerState;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn render_to_string(state: &CtrState, w: u16, h: u16) -> String {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::render(f, state)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..h {
            for x in 0..w {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tty_eligibility_fails_closed_for_json_and_pipes() {
        assert!(check_ctr_tui_tty(true, true, false).is_ok());
        assert!(check_ctr_tui_tty(true, true, true).is_err());
        assert!(check_ctr_tui_tty(false, true, false).is_err());
        assert!(check_ctr_tui_tty(true, false, false).is_err());
    }

    #[test]
    fn renders_all_tabs_at_80x24_120x40_and_24x10() {
        let mut state = CtrState::preview_default();
        for tab in CtrTab::ALL {
            state.tab = tab;
            for (w, h) in [(80, 24), (120, 40), (24, 10)] {
                let text = render_to_string(&state, w, h);
                assert!(!text.trim().is_empty(), "empty frame for {tab:?} {w}x{h}");
            }
        }
    }

    #[test]
    fn keyboard_navigation_lease_refusal_and_delete_confirmation() {
        let mut state = CtrState::preview_default();
        // Container 0 is Running with lease-01 + gpu0 -> delete refused.
        state.handle_key(CtrKey::Delete);
        assert!(!state.confirm_delete);
        assert!(state.status_line.contains("stopped"));

        // Move to container 1 (Stopped, holds lease-02) -> delete refused.
        state.handle_key(CtrKey::Down);
        assert_eq!(state.selected_container, 1);
        state.handle_key(CtrKey::Delete);
        assert!(!state.confirm_delete);
        assert!(state.status_line.contains("DatasetLease"));

        // Move to container 2 (Stopped, no leases/GPUs) -> confirm then cancel, then confirm delete.
        state.handle_key(CtrKey::Down);
        assert_eq!(state.selected_container, 2);
        state.handle_key(CtrKey::Delete);
        assert!(state.confirm_delete);
        state.handle_key(CtrKey::Esc);
        assert!(!state.confirm_delete);
        assert_eq!(state.snapshot.containers[2].state, ContainerState::Stopped);

        state.handle_key(CtrKey::Delete);
        assert!(state.confirm_delete);
        state.handle_key(CtrKey::Char('y'));
        assert!(!state.confirm_delete);
        assert_eq!(state.snapshot.containers[2].state, ContainerState::Deleted);

        // Tab cycling & quit.
        state.handle_key(CtrKey::Tab);
        assert_eq!(state.tab, CtrTab::Leases);
        state.handle_key(CtrKey::Tab);
        assert_eq!(state.tab, CtrTab::Gpus);
        state.handle_key(CtrKey::Tab);
        assert_eq!(state.tab, CtrTab::Spec);
        state.handle_key(CtrKey::Char('q'));
        assert!(state.should_quit);
    }

    #[test]
    fn zero_secret_display_across_all_tabs() {
        let mut state = CtrState::preview_default();
        let forbidden = [
            "password",
            "passphrase",
            "raw_key",
            "key_material",
            "secret",
        ];
        for tab in CtrTab::ALL {
            state.tab = tab;
            let frame = render_to_string(&state, 120, 40).to_ascii_lowercase();
            for word in forbidden {
                assert!(!frame.contains(word), "leaked `{word}` in {tab:?}");
            }
        }
    }
}
