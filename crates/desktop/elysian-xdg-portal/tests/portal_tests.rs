//! Integration and negative security tests for `elysian-xdg-portal` (`DAB-3677`).

#![forbid(unsafe_code)]

use elysian_xdg_portal::consent::{ConsentDecision, ConsentScope, ConsentStore};
use elysian_xdg_portal::inhibit::{INHIBIT_IDLE, INHIBIT_SUSPEND};
use elysian_xdg_portal::ipc::{dispatch_line, validate_socket_path};
use elysian_xdg_portal::notifications::Urgency;
use elysian_xdg_portal::screencast::{CursorMode, SourceType};
use elysian_xdg_portal::{MAX_NOTIFICATIONS, PortalBackend, PortalBroker, PortalError};

#[test]
fn fail_closed_backends_and_open_uri_and_settings() {
    assert!(matches!(
        PortalBroker::check_fail_closed(PortalBackend::Secret),
        Err(PortalError::DeniedFailClosed(_))
    ));
    assert!(matches!(
        PortalBroker::check_fail_closed(PortalBackend::Account),
        Err(PortalError::DeniedFailClosed(_))
    ));
    assert!(matches!(
        PortalBroker::check_fail_closed(PortalBackend::GlobalShortcuts),
        Err(PortalError::DeniedFailClosed(_))
    ));

    let mut broker = PortalBroker::new(Vec::new(), None);
    assert!(broker.open_uri.open("https://example.org/doc").is_ok());
    assert!(
        broker
            .open_uri
            .open("https://www.youtube.com/watch?v=RUe2BDz6RO4")
            .is_ok()
    );
    assert!(broker.open_uri.open("http://example.org").is_ok());
    assert!(broker.open_uri.open("mailto:dev@example.org").is_ok());
    assert!(broker.open_uri.open("javascript:alert(1)").is_err());
    assert!(broker.open_uri.open("data:text/html,hi").is_err());
    assert!(broker.open_uri.open("file:///etc/passwd").is_err());
    assert!(broker.open_uri.open("https://example.org/a\nb").is_err());
    assert!(broker.open_uri.open("https:no-authority").is_err());
    assert!(broker.open_uri.open("https://").is_err());
    assert!(broker.open_uri.open("https:///path").is_err());
    assert!(broker.open_uri.open("http://?q=1").is_err());
    assert!(broker.open_uri.open("http://#frag").is_err());

    assert_eq!(
        broker
            .settings
            .read("org.freedesktop.appearance", "color-scheme")
            .unwrap(),
        "1"
    );
    assert_eq!(
        broker
            .settings
            .read("org.freedesktop.appearance", "reduced-motion")
            .unwrap(),
        "0"
    );
    assert_eq!(
        broker
            .settings
            .read("org.elysian.desktop", "reduced-motion")
            .unwrap(),
        "false"
    );
    broker.settings.reduced_motion = true;
    assert_eq!(
        broker
            .settings
            .read("org.freedesktop.appearance", "reduced-motion")
            .unwrap(),
        "1"
    );
    assert_eq!(
        broker
            .settings
            .read("org.elysian.desktop", "reduced-motion")
            .unwrap(),
        "true"
    );
    assert!(
        broker
            .settings
            .read("org.freedesktop.secrets", "master-key")
            .is_err()
    );
    assert!(validate_socket_path("/tmp/../evil.sock").is_err());
    assert!(validate_socket_path(&format!("/{}", "a".repeat(120))).is_err());
}

#[test]
fn consent_screencast_notifications_and_inhibit_bounds() {
    let mut store = ConsentStore::new();
    assert!(matches!(
        store.authorize("org.mozilla.firefox", ConsentScope::ScreenCast, "monitor"),
        Err(PortalError::ConsentRequired(_))
    ));
    store
        .record(
            "org.mozilla.firefox",
            ConsentScope::ScreenCast,
            "monitor",
            ConsentDecision::AllowOnce,
        )
        .unwrap();
    store
        .authorize("org.mozilla.firefox", ConsentScope::ScreenCast, "monitor")
        .unwrap();
    assert!(store.is_empty());

    let mut broker = PortalBroker::new(Vec::new(), None);
    let sid = broker
        .screencast
        .create_session(
            "org.mozilla.firefox",
            SourceType::Monitor,
            CursorMode::Metadata,
        )
        .unwrap();
    assert!(
        broker
            .screencast
            .start_session(&sid, &mut broker.consent)
            .is_err()
    );
    broker
        .consent
        .record(
            "org.mozilla.firefox",
            ConsentScope::ScreenCast,
            "monitor",
            ConsentDecision::AllowSession,
        )
        .unwrap();
    let started = broker
        .screencast
        .start_session(&sid, &mut broker.consent)
        .unwrap();
    assert!(started.pipewire_token.unwrap().starts_with("pw-dmabuf-"));
    broker.screencast.close_session(&sid).unwrap();

    let n = broker
        .notifications
        .add("n1", "Hello\x07", "World\nOK", Urgency::Normal)
        .unwrap();
    assert_eq!(n.title, "Hello");
    assert_eq!(n.body, "WorldOK");
    for i in 1..MAX_NOTIFICATIONS {
        broker
            .notifications
            .add(&format!("id{i}"), "t", "b", Urgency::Low)
            .unwrap();
    }
    assert!(matches!(
        broker.notifications.add("overflow", "t", "b", Urgency::Low),
        Err(PortalError::CapacityExceeded("MAX_NOTIFICATIONS"))
    ));

    assert!(
        broker
            .inhibit
            .inhibit("org.mozilla.firefox", 0, "bad")
            .is_err()
    );
    assert!(
        broker
            .inhibit
            .inhibit("org.mozilla.firefox", 0x100, "bad")
            .is_err()
    );
    let inh = broker
        .inhibit
        .inhibit(
            "org.mozilla.firefox",
            INHIBIT_SUSPEND | INHIBIT_IDLE,
            "video playback",
        )
        .unwrap();
    broker.inhibit.uninhibit(inh.cookie).unwrap();

    let (resp, quit) = dispatch_line(&mut broker, "{\"cmd\":\"secret\"}");
    assert!(!quit);
    assert!(resp.contains("\"ok\":false"));

    // JSON key-injection regression: escaped `"cmd":"quit"` inside a value must not spoof `cmd`.
    let (spoof_resp, spoof_quit) =
        dispatch_line(&mut broker, r#"{"note":"\"cmd\":\"quit\"","cmd":"status"}"#);
    assert!(!spoof_quit);
    assert!(spoof_resp.contains("\"ok\":true"));
    assert!(spoof_resp.contains("\"consents\":"));
}

#[test]
fn firefox_desktop_info_and_screencast_handoff_hardening() {
    let mut broker = PortalBroker::new(Vec::new(), None);
    broker.screencast.configure_handoff(
        true,
        true,
        Some("/run/elysian-pipewire/pipewire-0".to_string()),
    );
    let (info, quit) = dispatch_line(&mut broker, r#"{"cmd":"desktop-info"}"#);
    assert!(!quit);
    assert!(info.contains("\"bus_name\":\"org.freedesktop.portal.Desktop\""));
    assert!(info.contains("\"org.freedesktop.portal.ScreenCast\""));
    assert!(info.contains("\"audio_handoff_enabled\":true"));
    assert!(info.contains("\"pipewire_socket_configured\":true"));
    assert!(!info.contains("/run/elysian-pipewire/pipewire-0"));

    broker
        .consent
        .record(
            "org.mozilla.firefox",
            ConsentScope::ScreenCast,
            "monitor",
            ConsentDecision::AllowSession,
        )
        .unwrap();
    let sid = broker
        .screencast
        .create_session(
            "org.mozilla.firefox",
            SourceType::Monitor,
            CursorMode::Metadata,
        )
        .unwrap();
    let (start_resp, _) = dispatch_line(
        &mut broker,
        &format!(r#"{{"cmd":"screencast-start","session_id":"{sid}"}}"#),
    );
    assert!(start_resp.contains("\"audio_handoff\":true"));
    assert!(start_resp.contains("\"pipewire_socket\":\"/run/elysian-pipewire/pipewire-0\""));
    // Starting an already-started session must fail closed rather than leaking a new node ID.
    assert!(
        broker
            .screencast
            .start_session(&sid, &mut broker.consent)
            .is_err()
    );
    broker.screencast.close_session(&sid).unwrap();

    broker.screencast.configure_handoff(false, false, None);
    assert!(matches!(
        broker.screencast.create_session(
            "org.mozilla.firefox",
            SourceType::Monitor,
            CursorMode::Hidden
        ),
        Err(PortalError::DeniedFailClosed(_))
    ));
    let (disabled_info, _) = dispatch_line(&mut broker, r#"{"cmd":"desktop-info"}"#);
    assert!(disabled_info.contains("\"screencast_enabled\":false"));
    assert!(!disabled_info.contains("\"org.freedesktop.portal.ScreenCast\""));
}

#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use elysian_xdg_portal::PortalBroker;
    use elysian_xdg_portal::consent::{ConsentDecision, ConsentScope};
    use elysian_xdg_portal::ipc::{bind_hardened_listener, serve_listener};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let base = if std::env::temp_dir().to_string_lossy().len() <= 40 {
                std::env::temp_dir()
            } else {
                PathBuf::from("/tmp")
            };
            let path = base.join(format!("xp-{label}-{pid}-{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn send_line(sock: &Path, line: &str) -> String {
        let mut s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(line.as_bytes()).unwrap();
        s.write_all(b"\n").unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        BufReader::new(s).read_line(&mut resp).unwrap();
        resp
    }

    #[test]
    fn hardened_socket_and_file_chooser_reject_symlinks_and_world_dir() {
        let world = TempDirGuard::new("w");
        fs::set_permissions(world.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_hardened_listener(&world.path().join("p.sock")).is_err());

        let tmp = TempDirGuard::new("fc");
        let root = tmp.path().join("dl");
        fs::create_dir(&root).unwrap();
        let file = root.join("ok.bin");
        fs::write(&file, b"hello").unwrap();
        let outside = tmp.path().join("secret.bin");
        fs::write(&outside, b"no").unwrap();
        let link = root.join("escape.bin");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert!(bind_hardened_listener(&link).is_err());
        assert!(bind_hardened_listener(&file).is_err());

        let mut broker = PortalBroker::new(vec![root.clone()], None);
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &file.to_string_lossy(),
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_ok()
        );
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &outside.to_string_lossy(),
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_err()
        );
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &link.to_string_lossy(),
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_err()
        );
        let traversal = format!("{}/../secret.bin", root.display());
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &traversal,
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_err()
        );
        let trailing_slash = format!("{}/new-download/", root.display());
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &trailing_slash,
                    elysian_xdg_portal::file_chooser::FileChooserMode::SaveFile
                )
                .is_err()
        );
        let valid_download = format!("{}/video.mp4", root.display());
        assert!(
            broker
                .file_chooser
                .validate_path(
                    &valid_download,
                    elysian_xdg_portal::file_chooser::FileChooserMode::SaveFile
                )
                .is_ok()
        );
        // Reject filesystem root or non-clean allowed roots even when constructed directly.
        let slash_broker = PortalBroker::new(vec![PathBuf::from("/")], None);
        assert!(
            slash_broker
                .file_chooser
                .validate_path(
                    &file.to_string_lossy(),
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_err()
        );
        let dirty_root_broker = PortalBroker::new(
            vec![PathBuf::from(format!("{}/../dl", root.display()))],
            None,
        );
        assert!(
            dirty_root_broker
                .file_chooser
                .validate_path(
                    &file.to_string_lossy(),
                    elysian_xdg_portal::file_chooser::FileChooserMode::OpenFile
                )
                .is_err()
        );
    }

    #[test]
    fn live_ipc_roundtrip_and_mock_logind_inhibit() {
        let tmp = TempDirGuard::new("ipc");
        let dl_dir = tmp.path().join("dl");
        fs::create_dir(&dl_dir).unwrap();
        let sample = dl_dir.join("page.html");
        fs::write(&sample, b"<html></html>").unwrap();

        let logind_sock = tmp.path().join("logind.sock");
        let logind_listener = UnixListener::bind(&logind_sock).unwrap();
        let logind_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = logind_listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(conn.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                conn.write_all(b"{\"ok\":true}\n").unwrap();
            }
        });

        let portal_sock = tmp.path().join("portal.sock");
        let listener = bind_hardened_listener(&portal_sock).unwrap();
        let mut broker = PortalBroker::new(vec![dl_dir], Some(logind_sock));
        broker
            .consent
            .record(
                "org.mozilla.firefox",
                ConsentScope::ScreenCast,
                "monitor",
                ConsentDecision::AllowSession,
            )
            .unwrap();

        let server = std::thread::spawn(move || {
            serve_listener(&listener, &mut broker, Some(9), Duration::from_secs(2)).unwrap()
        });

        let r_status = send_line(&portal_sock, "{\"cmd\":\"status\"}");
        let r_file = send_line(
            &portal_sock,
            &format!(
                "{{\"cmd\":\"file-open\",\"path\":\"{}\"}}",
                sample.display()
            ),
        );
        let r_sc_new = send_line(
            &portal_sock,
            "{\"cmd\":\"screencast-create\",\"app_id\":\"org.mozilla.firefox\",\"source\":\"monitor\"}",
        );
        let r_sc_start = send_line(
            &portal_sock,
            "{\"cmd\":\"screencast-start\",\"session_id\":\"sc-1\"}",
        );
        let r_uri = send_line(
            &portal_sock,
            "{\"cmd\":\"open-uri\",\"uri\":\"https://example.org\"}",
        );
        let r_inh = send_line(
            &portal_sock,
            "{\"cmd\":\"inhibit\",\"app_id\":\"org.mozilla.firefox\",\"flags\":12,\"reason\":\"video\"}",
        );
        let r_uninh = send_line(&portal_sock, "{\"cmd\":\"uninhibit\",\"cookie\":1}");
        let r_secret = send_line(&portal_sock, "{\"cmd\":\"secret\"}");
        let r_quit = send_line(&portal_sock, "{\"cmd\":\"quit\"}");

        assert_eq!(server.join().unwrap(), 9);
        logind_thread.join().unwrap();

        assert!(r_status.contains("\"ok\":true"));
        assert!(r_file.contains("\"ok\":true"));
        assert!(r_sc_new.contains("\"session_id\":\"sc-1\""));
        assert!(r_sc_start.contains("pw-dmabuf-"));
        assert!(r_uri.contains("\"scheme\":\"https\""));
        assert!(r_inh.contains("\"cookie\":1"));
        assert!(r_uninh.contains("\"ok\":true"));
        assert!(r_secret.contains("\"ok\":false"));
        assert!(r_quit.contains("\"action\":\"quit\""));
    }
}

#[test]
fn headless_self_check_verifies_interfaces_and_socket_hygiene() {
    let ok_report = elysian_xdg_portal::ipc::run_self_check(
        elysian_xdg_portal::ipc::DEFAULT_PORTAL_SOCKET,
        &[],
    );
    assert!(ok_report.ok);
    assert!(ok_report.socket_hygiene);
    assert_eq!(ok_report.checks_failed, 0);
    assert_eq!(ok_report.enabled_count, 6);
    assert_eq!(ok_report.fail_closed_count, 3);
    let json = ok_report.to_json();
    for iface in [
        "org.freedesktop.portal.FileChooser",
        "org.freedesktop.portal.ScreenCast",
        "org.freedesktop.portal.OpenURI",
        "org.freedesktop.portal.Notification",
        "org.freedesktop.portal.Settings",
        "org.freedesktop.portal.Inhibit",
        "org.freedesktop.portal.Secret",
    ] {
        assert!(json.contains(iface), "missing interface {iface} in {json}");
    }

    let bad_report = elysian_xdg_portal::ipc::run_self_check("../bad.sock", &[]);
    assert!(!bad_report.ok);
    assert!(!bad_report.socket_hygiene);
    assert!(bad_report.checks_failed >= 1);
}
