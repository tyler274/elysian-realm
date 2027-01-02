//! Integration and security tests for `elysian-greeter` (`DAB-3664`).

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use elysian_greeter::ipc::{
    MAX_DM_RESPONSE_BYTES, authenticate, launch_session, list_sessions, list_users, power_action,
    status, validate_dm_socket_path,
};
use elysian_greeter::render::{GlyphAtlas, build_draw_list, verify_draw_list};
use elysian_greeter::secret::{SecretBuffer, SecretError};
use elysian_greeter::state::{
    AuthStatus, FocusTarget, GreeterAction, GreeterState, KeyEvent, PowerAction, SessionItem,
    UserItem, compute_layout,
};
use elysian_greeter::theme::{
    Palette, RgbaColor, ThemeManifest, load_theme_dir, parse_theme_manifest,
};
use elysian_greeter::{MAX_DRAW_COMMANDS, MAX_PASSWORD_BYTES};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create private temp dir");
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

#[test]
fn secret_buffer_redacts_zeroizes_and_handles_utf8() {
    let mut sec = SecretBuffer::new();
    sec.push_str("s3cr3t-\u{00e9}").expect("push utf8");
    assert_eq!(sec.char_count(), 8);
    assert_eq!(sec.len(), 9);
    assert_eq!(format!("{sec:?}"), "SecretBuffer([REDACTED])");
    assert_eq!(format!("{sec}"), "[REDACTED]");
    assert_eq!(sec.push_char('\n'), Err(SecretError::InvalidControlByte));
    assert_eq!(sec.push_char('\0'), Err(SecretError::InvalidControlByte));
    assert!(sec.pop_char());
    assert_eq!(sec.as_bytes(), b"s3cr3t-");
    sec.clear();
    assert!(sec.is_empty());

    let too_long = "a".repeat(MAX_PASSWORD_BYTES + 1);
    assert_eq!(sec.push_str(&too_long), Err(SecretError::CapacityExceeded));
    assert!(sec.is_empty());
}

#[test]
fn theme_manifest_sandbox_and_default_palette() {
    let def = ThemeManifest::elysian_default();
    assert_eq!(def.name, "Elysian Realm");
    assert_eq!(def.palette, Palette::elysian_realm());
    assert_eq!(
        RgbaColor::parse_hex("#F4A6C1").map(RgbaColor::to_hex),
        Some("#f4a6c1ff".to_string())
    );

    assert!(parse_theme_manifest("exec = \"/bin/sh\"\n").is_err());
    assert!(parse_theme_manifest("qml = \"evil.qml\"\n").is_err());
    assert!(parse_theme_manifest("background_image = \"../escape.png\"\n").is_err());
    assert!(parse_theme_manifest("background_image = \"/etc/passwd.png\"\n").is_err());
    assert!(parse_theme_manifest("background_image = \"shell.sh\"\n").is_err());
    assert!(parse_theme_manifest("[palette]\naccent = not-hex\n").is_err());

    let td = TempDir::new("eg-theme");
    let valid_dir = td.path().join("sakura");
    fs::create_dir(&valid_dir).expect("create theme dir");
    fs::write(valid_dir.join("bg.png"), b"png").expect("write asset");
    fs::write(
        valid_dir.join("theme.toml"),
        "[theme]\nname = \"Miss Pink Elf\"\nbackground_image = \"bg.png\"\n[palette]\naccent = \"#f4a6c1\"\n[layout]\nfont_size_px = 18\n",
    )
    .expect("write theme");
    let loaded = load_theme_dir(&valid_dir).expect("load valid theme");
    assert_eq!(loaded.name, "Miss Pink Elf");
    assert_eq!(loaded.font_size_px, 18);

    let sym_dir = td.path().join("sym");
    fs::create_dir(&sym_dir).expect("create sym theme dir");
    std::os::unix::fs::symlink(valid_dir.join("theme.toml"), sym_dir.join("theme.toml"))
        .expect("create symlink manifest");
    assert!(load_theme_dir(&sym_dir).is_err());
}

#[test]
fn state_machine_hidpi_layout_and_masked_draw_list() {
    let mut state = GreeterState::new(
        vec![
            UserItem {
                username: "elysia".to_string(),
                display_name: "Elysia".to_string(),
            },
            UserItem {
                username: "guest".to_string(),
                display_name: "Guest".to_string(),
            },
        ],
        vec![
            SessionItem {
                id: "elysian-kwin".to_string(),
                label: "Elysian KWin".to_string(),
            },
            SessionItem {
                id: "weston".to_string(),
                label: "Weston".to_string(),
            },
        ],
    );

    assert_eq!(state.focus(), FocusTarget::PasswordField);
    for ch in "TopSecretPass!".chars() {
        state.handle_key(KeyEvent::Char(ch)).expect("type char");
    }
    let a11y = state.a11y_snapshot();
    assert!(!a11y.password_announcement.contains("TopSecret"));
    assert_eq!(a11y.password_announcement, "masked, 14 characters");

    let theme = ThemeManifest::elysian_default();
    for (w, h, scale) in [
        (1920, 1080, 100),
        (2560, 1440, 150),
        (3840, 2160, 200),
        (640, 480, 300),
    ] {
        let layout = compute_layout(w, h, scale);
        let list = build_draw_list(&state, &theme, &layout);
        assert!(list.commands.len() <= MAX_DRAW_COMMANDS);
        verify_draw_list(&list).expect("draw list within viewport");
        let rendered = format!("{list:?}");
        assert!(!rendered.contains("TopSecretPass!"));
        assert!(rendered.contains("**************"));
    }

    let atlas = GlyphAtlas::build_ascii(theme.font_size_px);
    assert_eq!(atlas.entries.len(), 95);

    state
        .handle_key(KeyEvent::ToggleHighContrast)
        .expect("toggle hc");
    assert!(state.high_contrast());
    state.handle_key(KeyEvent::BackTab).expect("focus user");
    assert_eq!(state.focus(), FocusTarget::UserSelector);
    state.handle_key(KeyEvent::NextItem).expect("next user");
    assert_eq!(
        state.selected_user().map(|u| u.username.as_str()),
        Some("guest")
    );
    state.handle_key(KeyEvent::Tab).expect("focus password");
    assert_eq!(
        state.handle_key(KeyEvent::Activate).expect("submit"),
        GreeterAction::SubmitAuth
    );
    state.record_auth_failure("invalid password");
    assert_eq!(state.masked_password_len(), 0);
    assert_eq!(state.auth_status(), AuthStatus::Rejected { attempts: 1 });
}

#[test]
fn dm_ipc_client_roundtrip_and_negative_security_checks() {
    let td = TempDir::new("eg-ipc");
    let sock_path = td.path().join("dm.sock");
    let victim = td.path().join("victim");
    fs::write(&victim, b"ok").expect("write victim");
    let link = td.path().join("link.sock");
    std::os::unix::fs::symlink(&victim, &link).expect("create symlink");

    assert!(validate_dm_socket_path(Path::new("relative.sock")).is_err());
    assert!(validate_dm_socket_path(Path::new("/a/../b.sock")).is_err());
    assert!(status(&victim, Duration::from_secs(1)).is_err());
    assert!(status(&link, Duration::from_secs(1)).is_err());

    let listener = UnixListener::bind(&sock_path).expect("bind mock dm");
    let server = thread::spawn(move || {
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read cmd");
            let reply = match line.trim_end() {
                "status" => "OK ready\n",
                "list-users" => "elysia\n",
                "list-sessions" => "elysian-kwin\n",
                "authenticate elysia hunter2" => "OK authenticated\n",
                "launch-session elysia elysian-kwin" => "OK launched\n",
                "power-action reboot" => "OK rebooting\n",
                _ => "ERR unexpected\n",
            };
            stream.write_all(reply.as_bytes()).expect("write reply");
        }
        let (mut stream, _) = listener.accept().expect("accept oversize");
        let _ = stream.write_all(&vec![b'x'; MAX_DM_RESPONSE_BYTES + 16]);
    });

    let timeout = Duration::from_secs(2);
    assert_eq!(status(&sock_path, timeout).expect("status"), "OK ready");
    assert_eq!(list_users(&sock_path, timeout).expect("users"), "elysia");
    assert_eq!(
        list_sessions(&sock_path, timeout).expect("sessions"),
        "elysian-kwin"
    );

    let mut sec = SecretBuffer::new();
    sec.push_str("hunter2").expect("push secret");
    assert_eq!(
        authenticate(&sock_path, "elysia", &sec, timeout).expect("auth"),
        "OK authenticated"
    );
    assert!(authenticate(&sock_path, "bad user", &sec, timeout).is_err());
    assert_eq!(
        launch_session(&sock_path, "elysia", "elysian-kwin", timeout).expect("launch"),
        "OK launched"
    );
    assert_eq!(
        power_action(&sock_path, PowerAction::Reboot, timeout).expect("power"),
        "OK rebooting"
    );
    assert!(status(&sock_path, timeout).is_err());
    server.join().expect("server join");
}

#[test]
fn headless_self_check_verifies_ipc_secret_and_frame() {
    let theme = ThemeManifest::elysian_default();
    let ok_report = elysian_greeter::ipc::run_self_check(
        Path::new(elysian_greeter::ipc::DEFAULT_DM_SOCKET_PATH),
        &theme,
        1920,
        1080,
        100,
        false,
    );
    assert!(ok_report.ok);
    assert!(ok_report.socket_hygiene);
    assert!(ok_report.ipc_framing);
    assert!(ok_report.secret_zeroization);
    assert!(ok_report.headless_frame);
    assert_eq!(ok_report.checks_failed, 0);
    let json = ok_report.to_json();
    assert!(json.contains("\"schema\":\"elysian-greeter-self-check/v1\""));
    assert!(json.contains("\"secret_zeroization\":true"));
    assert!(json.contains("\"ipc_framing\":true"));

    let bad_report = elysian_greeter::ipc::run_self_check(
        Path::new("../evil.sock"),
        &theme,
        1920,
        1080,
        100,
        false,
    );
    assert!(!bad_report.ok);
    assert!(!bad_report.socket_hygiene);
    assert!(bad_report.checks_failed >= 1);
}
