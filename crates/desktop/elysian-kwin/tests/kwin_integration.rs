//! End-to-end headless and IPC integration tests for `elysian-kwin`.

use elysian_kwin::{
    ControlCommand, DesktopId, EffectKind, FocusPolicy, OutputInfo, Point, QuickTileZone, Rect,
    RuleSet, StackLayer, Workspace, XWaylandBridge, XWaylandState, XWaylandWindow,
    compute_quick_tile, execute_command, glob_match_bounded,
};

#[test]
fn workspace_stacking_focus_policies_desktops_and_activities() {
    let out = OutputInfo::new("DP-1", Rect::new(0, 0, 1920, 1080)).unwrap();
    let mut ws = Workspace::new(out);
    let work_act = ws.add_activity("Work").unwrap();
    let d3 = ws.add_desktop("Desktop 3").unwrap();

    let w1 = ws
        .add_window(
            "org.elysia.term",
            "Terminal",
            Rect::new(10, 10, 600, 400),
            false,
        )
        .unwrap();
    let w2 = ws
        .add_window("org.elysia.bar", "Panel", Rect::new(0, 0, 1920, 32), false)
        .unwrap();
    ws.get_window_mut(w2).unwrap().layer = StackLayer::Dock;

    let stack = ws.stacking_order();
    assert_eq!(stack.len(), 2);
    assert_eq!(stack[0].id, w1);
    assert_eq!(stack[1].id, w2);

    ws.set_focus_policy(FocusPolicy::FocusStrictlyUnderMouse);
    assert_eq!(ws.handle_pointer_move(Point { x: 100, y: 100 }), Some(w1));
    assert_eq!(ws.handle_pointer_move(Point { x: 1500, y: 800 }), None);

    ws.set_focus_policy(FocusPolicy::FocusFollowsMouse);
    assert_eq!(ws.handle_pointer_move(Point { x: 100, y: 100 }), Some(w1));
    assert_eq!(ws.handle_pointer_move(Point { x: 1500, y: 800 }), Some(w1));

    ws.switch_desktop(d3).unwrap();
    assert_eq!(ws.focused(), None);
    assert!(ws.stacking_order().is_empty());

    ws.focus_window(w1).unwrap();
    assert_eq!(ws.active_desktop(), DesktopId(1));
    assert_eq!(ws.focused(), Some(w1));

    ws.switch_activity(work_act).unwrap();
    assert_eq!(ws.active_activity(), work_act);
    assert_eq!(ws.focused(), None);
}

#[test]
fn quick_tile_zones_and_magnetic_snapping() {
    let area = Rect::new(0, 0, 1921, 1081);
    let left = compute_quick_tile(area, QuickTileZone::Left);
    let right = compute_quick_tile(area, QuickTileZone::Right);
    assert_eq!(left.right(), right.x);
    assert_eq!(left.width + right.width, area.width);
    assert!(left.is_within(area) && right.is_within(area));

    let out = OutputInfo::new("DP-1", Rect::new(0, 0, 1920, 1080)).unwrap();
    let mut ws = Workspace::new(out);
    ws.set_snap_distance(16);
    let w1 = ws
        .add_window("org.elysia.a", "A", Rect::new(100, 100, 500, 400), false)
        .unwrap();
    let w2 = ws
        .add_window("org.elysia.b", "B", Rect::new(700, 100, 500, 400), false)
        .unwrap();

    let (snapped, edges) = ws.move_with_snap(w2, Rect::new(608, 10, 500, 400)).unwrap();
    assert_eq!(snapped.x, 600);
    assert_eq!(snapped.y, 0);
    assert!(edges.left && edges.top);

    let orig = ws.get_window(w1).unwrap().geometry;
    let tiled = ws.quick_tile(w1, QuickTileZone::TopRight).unwrap();
    assert_eq!(tiled, Rect::new(960, 0, 960, 540));
    let restored = ws.quick_tile(w1, QuickTileZone::None).unwrap();
    assert_eq!(restored, orig);
}

#[test]
fn window_rules_match_reload_and_direct_scanout() {
    let rules_text = "\
# sample rules
[game-rule]
app_id=glob:org.elysia.game*
desktop=2
fullscreen=true
direct_scanout=true

[x11-term]
title=contains:Legacy
is_xwayland=true
layer=above
opacity_permille=900
";
    let rules = RuleSet::parse_text(rules_text).unwrap();
    assert_eq!(rules.len(), 2);
    assert!(glob_match_bounded("org.elysia.*", "org.elysia.game1", 128).unwrap());
    assert!(RuleSet::parse_text("app_id=foo\n").is_err());

    let out = OutputInfo::new("DP-1", Rect::new(0, 0, 1920, 1080)).unwrap();
    let mut ws = Workspace::new(out);
    assert_eq!(ws.reload_rules(rules).unwrap(), 0);

    let game = ws
        .add_window(
            "org.elysia.game1",
            "Game",
            Rect::new(10, 10, 800, 600),
            false,
        )
        .unwrap();
    let gwin = ws.get_window(game).unwrap();
    assert_eq!(gwin.desktop, DesktopId(2));
    assert!(gwin.state.fullscreen);
    assert_eq!(gwin.geometry, Rect::new(0, 0, 1920, 1080));

    ws.switch_desktop(DesktopId(2)).unwrap();
    let scanout = ws.evaluate_direct_scanout();
    assert_eq!(scanout.candidate, Some(game));

    assert!(
        ws.effects_mut()
            .toggle_picker(EffectKind::Overview, 200)
            .unwrap()
    );
    assert_eq!(ws.evaluate_direct_scanout().candidate, None);
    assert!(
        ws.effects_mut()
            .toggle_picker(EffectKind::PresentWindows, 200)
            .unwrap()
    );
    assert!(!ws.effects().is_active(EffectKind::Overview));
    assert!(ws.effects().is_active(EffectKind::PresentWindows));
    assert!(
        !ws.effects_mut()
            .toggle_picker(EffectKind::PresentWindows, 200)
            .unwrap()
    );

    let legacy = ws
        .add_window("xterm", "Legacy Term", Rect::new(20, 20, 640, 480), true)
        .unwrap();
    let lwin = ws.get_window(legacy).unwrap();
    assert_eq!(lwin.layer, StackLayer::Above);
    assert_eq!(lwin.state.opacity_permille, 900);

    let mut quit = false;
    let listed = execute_command(&mut ws, ControlCommand::ListWindows, None, &mut quit);
    assert!(listed.starts_with("OK WINDOWS count=2 "));
    let tiled = execute_command(
        &mut ws,
        ControlCommand::Tile(legacy, QuickTileZone::Left),
        None,
        &mut quit,
    );
    assert!(tiled.starts_with("OK TILED "));
    let focused = execute_command(&mut ws, ControlCommand::Focus(game), None, &mut quit);
    assert!(focused.starts_with("OK FOCUSED "));
    let scan_cmd = execute_command(
        &mut ws,
        ControlCommand::DirectScanoutStatus,
        None,
        &mut quit,
    );
    assert!(scan_cmd.contains("active=true"));
    assert!(!quit);
}

#[test]
fn effects_alt_tab_and_xwayland_bridge_lifecycle() {
    let out = OutputInfo::new("DP-1", Rect::new(0, 0, 1920, 1080)).unwrap();
    let mut ws = Workspace::new(out);
    let w1 = ws
        .add_window("a", "A", Rect::new(0, 0, 100, 100), false)
        .unwrap();
    let w2 = ws
        .add_window("b", "B", Rect::new(10, 10, 100, 100), false)
        .unwrap();
    let mru = ws.focus_mru().to_vec();
    assert_eq!(mru, vec![w2, w1]);
    assert_eq!(ws.effects_mut().alt_tab_step(&mru, false), Some(w1));
    assert_eq!(ws.effects_mut().alt_tab_commit(), Some(w1));
    let _ = ws.advance_frame(500);
    assert_eq!(ws.stats().frames_rendered, 1);

    let mut xw = XWaylandBridge::new(true);
    assert!(xw.begin_start(64).is_err());
    xw.begin_start(0).unwrap();
    assert_eq!(xw.mark_ready().unwrap(), 0);
    xw.register_window(XWaylandWindow {
        x11_id: 0x42,
        wl_surface_id: 7,
        window_id: Some(w1),
        override_redirect: false,
    })
    .unwrap();
    assert_eq!(xw.window_count(), 1);
    for expected in 1..5 {
        let st = xw.record_crash();
        assert!(matches!(st, XWaylandState::Degraded { restarts, .. } if restarts == expected));
        assert_eq!(xw.window_count(), 0);
    }
    assert!(matches!(
        xw.record_crash(),
        XWaylandState::Failed { restarts: 5 }
    ));
    xw.reset_failure().unwrap();
    assert_eq!(xw.state(), XWaylandState::Stopped);
}

#[cfg(unix)]
mod unix_daemon_tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use elysian_kwin::{
        ControlCommand, DesktopId, KwinError, RuleSet, WINDOW_RULES_JSON_SCHEMA, Workspace,
        bind_hardened_unix_socket, execute_command, execute_command_with_rules_dir,
        load_rules_file, load_rules_file_confined,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "elysian-kwin-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn kwin_bin() -> &'static str {
        env!("CARGO_BIN_EXE_elysian-kwin")
    }

    fn cli_bin() -> &'static str {
        env!("CARGO_BIN_EXE_elysian-kwin-cli")
    }

    fn run_cli(socket: &Path, args: &[&str]) -> (bool, String) {
        let out = Command::new(cli_bin())
            .arg("--socket")
            .arg(socket)
            .args(args)
            .output()
            .expect("run elysian-kwin-cli");
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.status.success(), stdout)
    }

    #[test]
    fn rules_loader_and_socket_reject_symlinks_and_non_sockets() {
        let tmp = TempDir::new("reject");
        let real_rules = tmp.path().join("rules.ini");
        fs::write(&real_rules, "[r1]\napp_id=demo\ndesktop=2\n").unwrap();
        assert_eq!(load_rules_file(&real_rules).unwrap().len(), 1);
        let link_rules = tmp.path().join("link.ini");
        symlink(&real_rules, &link_rules).unwrap();
        assert!(matches!(
            load_rules_file(&link_rules),
            Err(KwinError::InvalidPath(_))
        ));

        let check = Command::new(kwin_bin())
            .args(["--check-config", "--rules", real_rules.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(check.status.success());
        assert!(String::from_utf8_lossy(&check.stdout).contains("rules=1"));

        let reg_sock = tmp.path().join("reg.sock");
        fs::write(&reg_sock, "not a socket").unwrap();
        let bad_reg = Command::new(kwin_bin())
            .args(["--headless", "--control-socket", reg_sock.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!bad_reg.status.success());
        assert_eq!(fs::read_to_string(&reg_sock).unwrap(), "not a socket");

        let link_sock = tmp.path().join("link.sock");
        symlink(&reg_sock, &link_sock).unwrap();
        let bad_link = Command::new(kwin_bin())
            .args([
                "--headless",
                "--control-socket",
                link_sock.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!bad_link.status.success());
    }

    #[test]
    fn headless_daemon_and_cli_end_to_end() {
        let tmp = TempDir::new("e2e");
        let rules_path = tmp.path().join("rules.ini");
        fs::write(&rules_path, "[demo]\napp_id=org.elysia.demo\ndesktop=2\n").unwrap();
        let ctrl_sock = tmp.path().join("control.sock");
        let wl_sock = tmp.path().join("wayland-0");

        let mut child = Command::new(kwin_bin())
            .args([
                "--headless",
                "--wayland-socket",
                wl_sock.to_str().unwrap(),
                "--control-socket",
                ctrl_sock.to_str().unwrap(),
                "--rules",
                rules_path.to_str().unwrap(),
            ])
            .spawn()
            .expect("spawn elysian-kwin");

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ctrl_sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctrl_sock.exists(), "control socket ready");

        let (ok, list) = run_cli(&ctrl_sock, &["list-windows"]);
        assert!(ok && list.starts_with("OK WINDOWS count=0"), "list={list}");

        let (ok, sw) = run_cli(&ctrl_sock, &["switch-desktop", "2"]);
        assert!(ok && sw.starts_with("OK DESKTOP id=2"), "sw={sw}");

        let (ok, rel) = run_cli(&ctrl_sock, &["reload-rules"]);
        assert!(ok && rel.contains("rules=1"), "rel={rel}");

        let (ok, stats) = run_cli(&ctrl_sock, &["stats"]);
        assert!(
            ok && stats.contains("desktop=2") && stats.contains("rules=1"),
            "stats={stats}"
        );

        let (ok, scan) = run_cli(&ctrl_sock, &["direct-scanout-status"]);
        assert!(ok && scan.starts_with("OK SCANOUT "), "scan={scan}");

        let (ok_focus, _) = run_cli(&ctrl_sock, &["focus", "99"]);
        assert!(!ok_focus);
        let (ok_tile, _) = run_cli(&ctrl_sock, &["tile", "99", "left"]);
        assert!(!ok_tile);

        let (ok, quit) = run_cli(&ctrl_sock, &["quit"]);
        assert!(ok && quit.starts_with("OK QUITTING"), "quit={quit}");

        let status = child.wait().expect("wait elysian-kwin");
        assert!(status.success());
        assert!(!ctrl_sock.exists());
    }

    #[test]
    fn json_window_rules_and_ini_parity() {
        let json_doc = format!(
            r#"{{
  "schema": "{WINDOW_RULES_JSON_SCHEMA}",
  "rules": [
    {{
      "name": "game",
      "matchAppId": "glob:org.elysia.game*",
      "matchTitle": null,
      "desktop": 2,
      "floating": false,
      "fullscreen": true,
      "above": true,
      "skipTaskbar": true,
      "directScanout": true,
      "quickTile": "maximize"
    }},
    {{
      "name": "popup",
      "matchAppId": null,
      "matchTitle": "contains:Dialog",
      "desktop": null,
      "floating": true,
      "fullscreen": null,
      "above": null,
      "skipTaskbar": null,
      "directScanout": false,
      "quickTile": "none"
    }}
  ]
}}"#
        );
        let parsed_json = RuleSet::parse_auto(&json_doc, Some(Path::new("window-rules.json")))
            .expect("parse json rules");
        assert_eq!(parsed_json.len(), 2);

        let ini_doc = "\
[game]
app_id=glob:org.elysia.game*
desktop=2
floating=false
fullscreen=true
keep_above=true
skip_taskbar=true
direct_scanout=true
quick_tile=maximize

[popup]
title=contains:Dialog
floating=true
direct_scanout=false
quick_tile=none
";
        let parsed_ini =
            RuleSet::parse_auto(ini_doc, Some(Path::new("rules.ini"))).expect("parse ini rules");
        assert_eq!(parsed_json, parsed_ini);

        assert!(RuleSet::parse_json(r#"{"schema":"wrong/v1","rules":[]}"#).is_err());
        assert!(
            RuleSet::parse_json(
                r#"{"schema":"elysian-kwin-window-rules/v1","rules":[],"extra":1}"#
            )
            .is_err()
        );
        assert!(
            RuleSet::parse_json(
                r#"{"schema":"elysian-kwin-window-rules/v1","rules":[{"name":"bad","matchAppId":"x","unknownKey":true}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn reload_rules_confinement_and_staging_bind_mode() {
        let tmp = TempDir::new("confine");
        let rules_dir = tmp.path().join("rules.d");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let valid_rule = rules_dir.join("10-app.json");
        fs::write(
            &valid_rule,
            r#"{"schema":"elysian-kwin-window-rules/v1","rules":[{"name":"r1","matchAppId":"org.elysia.ok","desktop":2}]}"#,
        )
        .unwrap();
        let outside_rule = outside_dir.join("escape.ini");
        fs::write(&outside_rule, "[bad]\napp_id=x\ndesktop=2\n").unwrap();
        let sym_escape = rules_dir.join("sym.ini");
        symlink(&outside_rule, &sym_escape).unwrap();

        assert!(matches!(
            load_rules_file_confined(&outside_rule, &rules_dir),
            Err(KwinError::InvalidPath(_))
        ));
        assert!(matches!(
            load_rules_file_confined(Path::new("../outside/escape.ini"), &rules_dir),
            Err(KwinError::InvalidPath(_))
        ));
        assert!(matches!(
            load_rules_file_confined(&sym_escape, &rules_dir),
            Err(KwinError::InvalidPath(_))
        ));
        assert_eq!(
            load_rules_file_confined(Path::new("10-app.json"), &rules_dir)
                .unwrap()
                .len(),
            1
        );

        let mut ws = Workspace::default();
        let mut quit = false;
        let denied_no_dir = execute_command(
            &mut ws,
            ControlCommand::ReloadRules(Some(valid_rule.clone())),
            None,
            &mut quit,
        );
        assert!(denied_no_dir.starts_with("ERR "), "got={denied_no_dir}");

        let denied_escape = execute_command_with_rules_dir(
            &mut ws,
            ControlCommand::ReloadRules(Some(outside_rule)),
            None,
            Some(&rules_dir),
            &mut quit,
        );
        assert!(denied_escape.starts_with("ERR "), "got={denied_escape}");

        let allowed = execute_command_with_rules_dir(
            &mut ws,
            ControlCommand::ReloadRules(Some(valid_rule)),
            None,
            Some(&rules_dir),
            &mut quit,
        );
        assert!(
            allowed.starts_with("OK RULES_RELOADED rules=1"),
            "got={allowed}"
        );
        assert_eq!(
            ws.rules().iter().next().unwrap().action.desktop,
            Some(DesktopId(2))
        );
        assert_eq!(ws.rules().iter().next().unwrap().action.quick_tile, None);

        let check_json = Command::new(kwin_bin())
            .args(["--check-config"])
            .env("ELYSIAN_KWIN_WINDOW_RULES", rules_dir.join("10-app.json"))
            .output()
            .unwrap();
        assert!(check_json.status.success());
        assert!(String::from_utf8_lossy(&check_json.stdout).contains("rules=1"));

        let sock = tmp.path().join("staged.sock");
        let (_listener, _guard) = bind_hardened_unix_socket(&sock).expect("staging bind");
        let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let leftovers = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".k"))
            .count();
        assert_eq!(leftovers, 0);
    }
}
