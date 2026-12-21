//! Headless-friendly `ratatui` TextUI LiveUSB OS installer.
//!
//! Architecture:
//! - [`state`]: pure-safe, zero-I/O 6-step deterministic wizard state machine.
//! - [`ui`]: `ratatui` renderer supporting `80x24`, `120x40`, and compact `24x10`.
//! - `kani_proofs`: zero-`kani::assume` formal verification harnesses (enabled under `#[cfg(kani)]`).
//! - [`TerminalGuard`]: RAII drop guard restoring raw mode, alternate screen, and cursor.

pub mod ai_assistant;
#[cfg(kani)]
pub mod kani_proofs;
pub mod state;
pub mod ui;

use crate::install::InstallPlan;
use crate::oracle::ORACLES;
use crate::privilege::{
    Action, CommandRequest, ElevatedCommand, ElevationBroker, EnvProbe, PrivilegeError, TargetPath,
    backend_slug, build_elevated_command, probe_env,
};
use crate::profiles::{CyreneProfileOptions, build_cyrene_spec};
use crate::provision::{PlanOptions, ZdbStatus, build_plan, verify_pool_with_zdb};
use crate::tui::state::{EnvSummary, VerifyStatus, WizardAction, WizardKey, WizardState};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{self, IsTerminal, Stdout};
use std::time::Duration;

/// Check whether an interactive TUI session is allowed for the current caller.
///
/// Fails closed when `--json` is requested or either stdin/stdout is not a TTY,
/// ensuring scripted CLI commands are never hijacked.
pub fn check_tui_tty(
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    force_json: bool,
) -> Result<(), String> {
    if force_json {
        return Err(
            "cannot launch interactive TUI with --json (use `elysian-realm install plan --json`)"
                .into(),
        );
    }
    if !stdin_is_tty || !stdout_is_tty {
        return Err(
            "interactive TUI requires both stdin and stdout to be TTYs (use `elysian-realm install plan` for non-interactive mode)"
                .into(),
        );
    }
    Ok(())
}

/// Check TTY eligibility using the live process streams.
pub fn check_tui_tty_from_env(force_json: bool) -> Result<(), String> {
    check_tui_tty(
        io::stdin().is_terminal(),
        io::stdout().is_terminal(),
        force_json,
    )
}

/// Collect a non-secret environment summary for Step 1 (`Welcome & Environment`).
pub fn detect_env_summary() -> EnvSummary {
    let stdin_tty = io::stdin().is_terminal();
    let stdout_tty = io::stdout().is_terminal();
    let has_display =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "elysian-live".into());
    let live_usb_mode =
        std::path::Path::new("/etc/elysian-live-usb").exists() || hostname.contains("live");
    EnvSummary {
        is_tty_stdin: stdin_tty,
        is_tty_stdout: stdout_tty,
        is_headless: !has_display,
        live_usb_mode,
        oracle_count: ORACLES.len(),
        hostname,
        arch: std::env::consts::ARCH.into(),
    }
}

/// RAII guard that always restores terminal state on exit, error, or unwind.
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    raw_mode_enabled: bool,
    alt_screen_entered: bool,
}

impl TerminalGuard {
    /// Enter raw mode and the alternate screen, returning an RAII restore guard.
    pub fn enter() -> Result<Self, String> {
        enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(format!("enter alternate screen: {e}"));
        }
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => {
                let mut fallback = io::stdout();
                let _ = execute!(fallback, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                return Err(format!("create ratatui terminal: {e}"));
            }
        };
        let _ = terminal.hide_cursor();
        let _ = terminal.clear();
        Ok(Self {
            terminal,
            raw_mode_enabled: true,
            alt_screen_entered: true,
        })
    }

    /// Borrow the managed `ratatui::Terminal`.
    pub fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    /// Explicitly restore the terminal once (also invoked automatically on `Drop`).
    pub fn restore(&mut self) {
        let _ = self.terminal.show_cursor();
        if self.alt_screen_entered {
            let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
            self.alt_screen_entered = false;
        }
        if self.raw_mode_enabled {
            let _ = disable_raw_mode();
            self.raw_mode_enabled = false;
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Convert a `crossterm` key event into a pure [`WizardKey`].
pub fn map_crossterm_key(key: KeyEvent) -> Option<WizardKey> {
    if key.kind != KeyEventKind::Press && key.kind != KeyEventKind::Repeat {
        return None;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        return match key.code {
            KeyCode::Char('c') | KeyCode::Char('C') => Some(WizardKey::Quit),
            KeyCode::Char('e') | KeyCode::Char('E') => Some(WizardKey::ConfirmExecute),
            _ => None,
        };
    }
    match key.code {
        KeyCode::Up => Some(WizardKey::Up),
        KeyCode::Down => Some(WizardKey::Down),
        KeyCode::Left => Some(WizardKey::Left),
        KeyCode::Right => Some(WizardKey::Right),
        KeyCode::Tab => Some(WizardKey::Next),
        KeyCode::BackTab => Some(WizardKey::Prev),
        KeyCode::Enter => Some(WizardKey::Enter),
        KeyCode::Backspace => Some(WizardKey::Backspace),
        KeyCode::Esc => Some(WizardKey::Quit),
        KeyCode::Char(' ') => Some(WizardKey::Toggle),
        KeyCode::Char(c) => Some(WizardKey::Char(c)),
        _ => None,
    }
}

/// Build an in-memory [`InstallPlan`] directly from the current wizard selections.
pub fn build_install_plan_from_state(state: &WizardState) -> Result<InstallPlan, String> {
    let profile_opts = CyreneProfileOptions {
        rpool_topology: Some(state.topology.as_str().to_string()),
        include_bpool: state.with_bpool,
        include_agents: Some(state.include_agents),
        swap_backend: Some(state.swap_backend.as_str().to_string()),
        root_key_location: Some(state.keylocation()),
        ..CyreneProfileOptions::default()
    };
    let spec = build_cyrene_spec(&profile_opts);
    let storage = build_plan(
        &spec,
        &PlanOptions {
            allow_unsafe_zvol_swap: state.allow_zvol_swap,
            allow_image_files: state.allow_image_files,
            mount_root: state.mount_root.clone(),
            mode: if state.dry_run {
                "dry-run".into()
            } else {
                "apply".into()
            },
            ..PlanOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(InstallPlan::build_with_options(
        state.profile.clone(),
        state.flake_ref.clone(),
        state.mount_root.clone(),
        state.enable_sprout,
        state.verify_zdb,
        storage,
    ))
}

/// Run the interactive TextUI wizard loop with fail-closed TTY checks and RAII restore.
pub fn run_tui(mut state: WizardState, force_json: bool) -> Result<WizardState, String> {
    check_tui_tty_from_env(force_json)?;
    if let Ok(plan) = build_install_plan_from_state(&state) {
        state.planned_step_count = plan.steps.len();
    }

    let mut guard = TerminalGuard::enter()?;
    loop {
        if let Ok(plan) = build_install_plan_from_state(&state) {
            state.planned_step_count = plan.steps.len();
        }
        guard
            .terminal_mut()
            .draw(|f| ui::render(f, &state))
            .map_err(|e| format!("render frame: {e}"))?;

        if event::poll(Duration::from_millis(100)).map_err(|e| format!("poll event: {e}"))? {
            let ev = event::read().map_err(|e| format!("read event: {e}"))?;
            if let Event::Key(key) = ev
                && let Some(wk) = map_crossterm_key(key)
            {
                match state.handle_key(wk) {
                    WizardAction::Continue => {}
                    WizardAction::Quit => break,
                    WizardAction::StartExecute => {
                        run_plan_first_execution(&mut state);
                    }
                }
            }
        }
    }
    guard.restore();
    Ok(state)
}

/// Preview the least-privilege elevated command contract for `state` without executing it.
pub fn preview_elevation_for_state(
    state: &WizardState,
    exe: &str,
    probe: EnvProbe,
) -> Result<ElevatedCommand, PrivilegeError> {
    let req = CommandRequest {
        action: Action::BootInstall,
        executable: exe.to_string(),
        args: vec![
            "install".to_string(),
            "apply".to_string(),
            "--profile".to_string(),
            state.profile.clone(),
            "--root".to_string(),
            state.mount_root.clone(),
        ],
        targets: vec![TargetPath::regular_path(state.mount_root.clone())],
        extra_env: std::collections::BTreeMap::new(),
    };
    build_elevated_command(&req, probe)
}

/// Builds a least-privilege [`ElevationBroker`] plan routing wizard execution through
/// `Action::ZfsProvision` (`moe.dabney.elysian.zfs.provision`) with every planned disk target
/// and `mount_root` explicitly listed in `CommandRequest::targets`.
pub fn build_provision_elevation_plan(
    state: &WizardState,
    exe: &str,
    broker: &ElevationBroker,
    plan: &InstallPlan,
) -> Result<ElevatedCommand, PrivilegeError> {
    let mut args = vec![
        "provision".to_string(),
        "apply".to_string(),
        "--profile".to_string(),
        state.profile.clone(),
        "--root".to_string(),
        state.mount_root.clone(),
        "--topology".to_string(),
        state.topology.as_str().to_string(),
    ];
    if state.with_bpool {
        args.push("--with-bpool".to_string());
    }
    if !state.include_agents {
        args.push("--no-agents".to_string());
    }
    if state.allow_image_files {
        args.push("--allow-image-files".to_string());
    }
    if state.allow_zvol_swap {
        args.push("--allow-unsafe-zvol-swap".to_string());
    }
    let mut targets: Vec<TargetPath> = plan
        .storage_plan
        .disks
        .iter()
        .map(|d| TargetPath::block_device(d.clone(), state.allow_image_files))
        .collect();
    targets.push(TargetPath::regular_path(state.mount_root.clone()));

    let req = CommandRequest {
        action: Action::ZfsProvision,
        executable: exe.to_string(),
        args,
        targets,
        extra_env: std::collections::BTreeMap::new(),
    };
    broker.plan(&req)
}

/// Populate Step 6 with honest plan-first execution & `zdb` verification status.
///
/// Even when the confirmation gate is satisfied, this function records each
/// step honestly as `pass` / `fail` / `skipped` without fabricating success.
fn run_plan_first_execution(state: &mut WizardState) {
    state.execution_log.clear();
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "/run/current-system/sw/bin/elysian-realm".to_string());
    let probe = probe_env(state.env.is_tty_stdin && state.env.is_tty_stdout);
    let broker = ElevationBroker::new(probe, state.dry_run);
    match build_install_plan_from_state(state) {
        Ok(plan) => {
            state.planned_step_count = plan.steps.len();
            match build_provision_elevation_plan(state, &exe, &broker, &plan) {
                Ok(cmd) => {
                    state.record_step_result(
                        "privilege",
                        "zfs-provision-elevation",
                        VerifyStatus::Skipped,
                        format!(
                            "mode={} backend={} polkit={} env_clear={} disks={}",
                            broker.mode_label(),
                            backend_slug(cmd.backend),
                            cmd.polkit_action_id.unwrap_or("none"),
                            cmd.env_clear,
                            plan.storage_plan.disks.len()
                        ),
                    );
                }
                Err(PrivilegeError::BackendRefused(reason)) => {
                    state.record_step_result(
                        "privilege",
                        "zfs-provision-elevation",
                        VerifyStatus::Skipped,
                        reason.to_string(),
                    );
                }
                Err(err) => {
                    state.record_step_result(
                        "privilege",
                        "zfs-provision-elevation",
                        VerifyStatus::Fail,
                        err.to_string(),
                    );
                }
            }
            for step in &plan.steps {
                state.record_step_result(
                    step.phase.clone(),
                    step.step.clone(),
                    VerifyStatus::Skipped,
                    format!("planned (interactive dry preview): {}", step.argv.join(" ")),
                );
            }
            if state.verify_zdb {
                let report = verify_pool_with_zdb("rpool", "zdb", false);
                let zstatus = match report.status {
                    ZdbStatus::Pass => VerifyStatus::Pass,
                    ZdbStatus::Fail => VerifyStatus::Fail,
                    ZdbStatus::Skipped => VerifyStatus::Skipped,
                };
                state.set_zdb_status(zstatus);
                state.record_step_result("verify", "zdb-check", zstatus, report.detail);
            } else {
                state.set_zdb_status(VerifyStatus::Skipped);
                state.record_step_result(
                    "verify",
                    "zdb-check",
                    VerifyStatus::Skipped,
                    "disabled by user",
                );
            }
        }
        Err(err) => {
            state.set_zdb_status(VerifyStatus::Fail);
            state.record_step_result("plan", "build-plan", VerifyStatus::Fail, err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::state::{CONFIRM_PHRASE, KeyMode, SwapBackend, WizardStep};
    use ratatui::backend::TestBackend;

    fn render_to_string(state: &WizardState, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::render(f, state)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tty_eligibility_fails_closed_for_json_and_pipes() {
        assert!(check_tui_tty(true, true, false).is_ok());
        assert!(check_tui_tty(true, true, true).is_err());
        assert!(check_tui_tty(false, true, false).is_err());
        assert!(check_tui_tty(true, false, false).is_err());
        assert!(check_tui_tty(false, false, false).is_err());
    }

    #[test]
    fn renders_all_steps_at_80x24_120x40_and_24x10() {
        let mut state = WizardState::new(EnvSummary::default());
        state.record_step_result("zpool", "create-pool-rpool", VerifyStatus::Pass, "ok");
        state.record_step_result("verify", "zdb-check", VerifyStatus::Skipped, "zdb missing");
        state.set_zdb_status(VerifyStatus::Skipped);

        for (w, h) in [(80, 24), (120, 40), (24, 10)] {
            for step in WizardStep::ALL {
                state.step = step;
                state.focus_index = 0;
                let frame = render_to_string(&state, w, h);
                assert!(
                    frame.contains(step.short_title()),
                    "missing step title `{}` at {w}x{h}:\n{frame}",
                    step.short_title()
                );
            }
        }
    }

    #[test]
    fn keyboard_walkthrough_rejects_then_accepts_confirmation_gate() {
        let mut state = WizardState::new(EnvSummary::default());
        // Step 1 -> Step 2 (Storage)
        assert_eq!(state.handle_key(WizardKey::Enter), WizardAction::Continue);
        assert_eq!(state.step, WizardStep::Storage);
        // Toggle bpool on (focus 2)
        state.handle_key(WizardKey::Down);
        state.handle_key(WizardKey::Down);
        state.handle_key(WizardKey::Toggle);
        assert!(state.with_bpool);

        // Step 2 -> Step 3 (Encryption)
        state.handle_key(WizardKey::Next);
        assert_eq!(state.step, WizardStep::Encryption);
        assert!(!state.allow_zvol_swap);

        // Step 3 -> Step 4 (Bootloader)
        state.handle_key(WizardKey::Next);
        assert_eq!(state.step, WizardStep::Bootloader);
        assert!(!state.enable_sprout);

        // Step 4 -> Step 5 (Review)
        state.handle_key(WizardKey::Next);
        assert_eq!(state.step, WizardStep::Review);
        let locked_view = render_to_string(&state, 80, 24);
        assert!(locked_view.contains("LOCKED"));
        assert!(locked_view.contains("MISMATCH"));

        // Attempt execute while dry_run=true -> rejected.
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);

        // Disarm dry-run (focus 0).
        state.handle_key(WizardKey::Toggle);
        assert!(!state.dry_run);

        // Type wrong phrase first -> rejected.
        state.handle_key(WizardKey::Down);
        state.handle_key(WizardKey::Enter);
        for ch in "NOPE".chars() {
            state.handle_key(WizardKey::Char(ch));
        }
        state.handle_key(WizardKey::Enter);
        assert!(!state.confirm_phrase_matches());
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);

        // Clear and type exact confirmation phrase -> accepted.
        state.handle_key(WizardKey::Enter);
        for _ in 0..4 {
            state.handle_key(WizardKey::Backspace);
        }
        for ch in CONFIRM_PHRASE.chars() {
            state.handle_key(WizardKey::Char(ch));
        }
        state.handle_key(WizardKey::Enter);
        assert!(state.confirm_phrase_matches());

        let unlocked_view = render_to_string(&state, 80, 24);
        assert!(unlocked_view.contains("MATCHED"));
        assert!(unlocked_view.contains("Execute Install"));

        // Trigger Execute (focus 2).
        state.handle_key(WizardKey::Down);
        assert_eq!(
            state.handle_key(WizardKey::Enter),
            WizardAction::StartExecute
        );
        assert_eq!(state.step, WizardStep::Execute);
        assert!(state.execute_triggered);

        // Populate honest status entries and verify Step 6 rendering.
        state.record_step_result("zpool", "create-pool-rpool", VerifyStatus::Pass, "ok");
        state.record_step_result("verify", "zdb-check", VerifyStatus::Skipped, "skipped");
        state.set_zdb_status(VerifyStatus::Skipped);
        let exec_view = render_to_string(&state, 80, 24);
        assert!(exec_view.contains("[PASS]"));
        assert!(exec_view.contains("[SKIPPED]"));
        assert!(exec_view.contains("zdb: SKIPPED"));
    }

    #[test]
    fn zero_secret_display_across_all_steps() {
        let mut state = WizardState::new(EnvSummary::default());
        state.key_mode = KeyMode::RawKeyFile;
        state.raw_key_path = "/etc/zfs/keys/rpool.key".into();
        state.swap_backend = SwapBackend::Partition;
        let forbidden_markers = [
            "--passphrase",
            "--password",
            "--raw-key",
            "--key-bytes",
            "--secret",
        ];
        for step in WizardStep::ALL {
            state.step = step;
            let frame = render_to_string(&state, 120, 40);
            for marker in forbidden_markers {
                assert!(
                    !frame.contains(marker),
                    "forbidden secret marker `{marker}` appeared in step {step:?}"
                );
            }
        }
        state.step = WizardStep::Encryption;
        let enc_frame = render_to_string(&state, 120, 40);
        assert!(enc_frame.contains("aes-256-gcm"));
        assert!(enc_frame.contains("never stored, logged, or echoed"));
    }

    #[test]
    fn build_plan_from_default_state_succeeds() {
        let state = WizardState::new(EnvSummary::default());
        let plan = build_install_plan_from_state(&state).unwrap();
        assert!(!plan.enable_sprout);
        assert!(plan.steps.iter().any(|s| s.step == "post-check-zdb"));
    }

    #[test]
    fn preview_elevation_for_state_enforces_privilege_broker_rules() {
        let state = WizardState::new(EnvSummary::default());
        let interactive_probe = EnvProbe {
            is_root: false,
            graphical: false,
            interactive: true,
            has_pkexec: false,
            has_run0: true,
            has_sudo: false,
        };
        let cmd = preview_elevation_for_state(
            &state,
            "/nix/store/000/bin/elysian-realm",
            interactive_probe,
        )
        .unwrap();
        assert_eq!(
            cmd.polkit_action_id,
            Some(crate::privilege::POLKIT_BOOT_INSTALL)
        );
        assert!(cmd.env_clear);
        assert_eq!(cmd.argv[0], "run0");

        let shell_err = preview_elevation_for_state(&state, "/bin/sh", interactive_probe);
        assert!(matches!(
            shell_err,
            Err(PrivilegeError::ForbiddenShellExecutable(_))
        ));

        let mut bad_state = state;
        bad_state.mount_root = "/mnt/../etc".to_string();
        let trav_err = preview_elevation_for_state(
            &bad_state,
            "/nix/store/000/bin/elysian-realm",
            interactive_probe,
        );
        assert!(matches!(
            trav_err,
            Err(PrivilegeError::InvalidTargetPath(_))
        ));
    }

    #[test]
    fn tui_wizard_routes_through_elevation_broker_and_loopback_zdb() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let mut state = WizardState::new(EnvSummary::default());
        state.allow_image_files = true;
        state.with_bpool = true;
        state.verify_zdb = true;
        let plan = build_install_plan_from_state(&state).unwrap();

        let exe = "/nix/store/000/bin/elysian-realm";
        for (probe, expected_backend, expected_mode) in [
            (
                EnvProbe {
                    is_root: false,
                    graphical: true,
                    interactive: true,
                    has_pkexec: true,
                    has_run0: true,
                    has_sudo: true,
                },
                "polkit",
                "polkit",
            ),
            (
                EnvProbe {
                    is_root: false,
                    graphical: false,
                    interactive: true,
                    has_pkexec: false,
                    has_run0: true,
                    has_sudo: true,
                },
                "run0",
                "run0",
            ),
            (
                EnvProbe {
                    is_root: false,
                    graphical: false,
                    interactive: true,
                    has_pkexec: false,
                    has_run0: false,
                    has_sudo: true,
                },
                "sudo",
                "sudo",
            ),
            (
                EnvProbe {
                    is_root: false,
                    graphical: false,
                    interactive: false,
                    has_pkexec: false,
                    has_run0: true,
                    has_sudo: false,
                },
                "run0",
                "dry-run",
            ),
        ] {
            let broker = ElevationBroker::new(probe, expected_mode == "dry-run");
            assert_eq!(broker.mode_label(), expected_mode);
            let cmd = build_provision_elevation_plan(&state, exe, &broker, &plan).unwrap();
            assert_eq!(backend_slug(cmd.backend), expected_backend);
            assert_eq!(
                cmd.polkit_action_id,
                Some(crate::privilege::POLKIT_ZFS_PROVISION)
            );
            assert!(cmd.env_clear);
            assert!(cmd.argv.iter().any(|a| a == "--with-bpool"));
            assert!(cmd.argv.iter().any(|a| a == "--allow-image-files"));
        }

        // Verify non-/dev/ disk target is rejected when allow_image_files=false.
        let mut strict_state = state.clone();
        strict_state.allow_image_files = false;
        let mut fake_plan = plan.clone();
        fake_plan.storage_plan.disks = vec!["/tmp/loop.img".to_string()];
        let run0_broker = ElevationBroker::new(
            EnvProbe {
                is_root: false,
                graphical: false,
                interactive: true,
                has_pkexec: false,
                has_run0: true,
                has_sudo: false,
            },
            false,
        );
        assert!(matches!(
            build_provision_elevation_plan(&strict_state, exe, &run0_broker, &fake_plan),
            Err(PrivilegeError::NonDevTargetRefused(_))
        ));

        // Walk headless TestBackend through Review -> Execute -> Step 6 log.
        state.step = WizardStep::Review;
        state.focus_index = 0;
        state.handle_key(WizardKey::Toggle);
        assert!(!state.dry_run);
        state.handle_key(WizardKey::Down);
        state.handle_key(WizardKey::Enter);
        for ch in CONFIRM_PHRASE.chars() {
            state.handle_key(WizardKey::Char(ch));
        }
        state.handle_key(WizardKey::Enter);
        let action = state.handle_key(WizardKey::ConfirmExecute);
        assert_eq!(action, WizardAction::StartExecute);
        run_plan_first_execution(&mut state);
        assert!(
            state
                .execution_log
                .iter()
                .any(|e| e.phase == "privilege" && e.step == "zfs-provision-elevation")
        );
        let rendered = render_to_string(&state, 80, 24);
        assert!(rendered.contains("zfs-provision-elevation"));

        // Exercise sparse loopback image creation + zdb check honestly.
        let tmp = std::env::temp_dir().join(format!(
            "elysian-tui-loopback-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let img = tmp.join("rpool-disk0.img");
        let created = crate::provision::create_sparse_images(&[img.as_path()], 64);
        assert!(created.is_ok(), "{created:?}");
        assert!(img.is_file());
        let zdb_report = verify_pool_with_zdb(img.to_str().unwrap(), "nonexistent-zdb-bin", false);
        assert_eq!(zdb_report.status, ZdbStatus::Skipped);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
