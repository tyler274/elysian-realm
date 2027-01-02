//! Hardened Unix domain socket IPC server and line-framed JSON dispatcher for
//! `elysian-xdg-portal`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::file_chooser::FileChooserMode;
use crate::notifications::Urgency;
use crate::screencast::{CursorMode, SourceType};
use crate::{
    MAX_PORTAL_REQUEST_BYTES, PORTAL_DESKTOP_BUS_NAME, PortalBackend, PortalBroker, PortalError,
};

/// Default hardened Unix IPC socket path.
pub const DEFAULT_PORTAL_SOCKET: &str = "/run/elysian-xdg-portal/portal.sock";

/// Maximum `sun_path` byte length for Unix domain sockets.
pub const MAX_SUN_PATH_BYTES: usize = 107;

/// Validate a safe absolute socket path within the 107-byte `sun_path` bound.
pub fn validate_socket_path(path: &str) -> Result<(), PortalError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(PortalError::PathRejected(format!(
            "unsafe portal socket path: {path}"
        )));
    }
    if path.len() > MAX_SUN_PATH_BYTES {
        return Err(PortalError::PathRejected(format!(
            "portal socket path exceeds {MAX_SUN_PATH_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Bind a hardened Unix stream listener rejecting symlinks, non-sockets, and
/// world-accessible parent directories.
#[cfg(unix)]
pub fn bind_hardened_listener(path: &Path) -> Result<UnixListener, PortalError> {
    let raw = path
        .to_str()
        .ok_or_else(|| PortalError::PathRejected("non-UTF-8 socket path".into()))?;
    validate_socket_path(raw)?;
    let parent = path
        .parent()
        .ok_or_else(|| PortalError::PathRejected("socket path has no parent".into()))?;
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|err| PortalError::Io(format!("stat socket parent failed: {err}")))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(PortalError::PathRejected(
            "socket parent is symlink or non-directory".into(),
        ));
    }
    let pmode = pmeta.permissions().mode();
    if pmode & 0o007 != 0 {
        return Err(PortalError::PathRejected(format!(
            "socket parent grants world access (mode={pmode:o})"
        )));
    }
    remove_stale_socket(path)?;
    let listener =
        UnixListener::bind(path).map_err(|err| PortalError::Io(format!("bind failed: {err}")))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .map_err(|err| PortalError::Io(format!("chmod failed: {err}")))?;
    Ok(listener)
}

#[cfg(unix)]
fn remove_stale_socket(path: &Path) -> Result<(), PortalError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(PortalError::PathRejected(
                    "refusing to unlink symlink or non-socket".into(),
                ));
            }
            fs::remove_file(path)
                .map_err(|err| PortalError::Io(format!("remove stale socket failed: {err}")))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PortalError::Io(format!("stat socket failed: {err}"))),
    }
}

/// Escape text safely for JSON string output.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {}
            other => out.push(other),
        }
    }
    out
}

fn find_top_level_key<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut string_start = 0usize;
    let mut expect_key = true;
    for (idx, ch) in json.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
                if depth == 1 && expect_key && &json[string_start..idx] == key {
                    let rest = json[idx + 1..].trim_start();
                    if let Some(after_colon) = rest.strip_prefix(':') {
                        return Some(after_colon.trim_start());
                    }
                }
                expect_key = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                string_start = idx + 1;
            }
            '{' => {
                depth = depth.saturating_add(1);
                if depth == 1 {
                    expect_key = true;
                }
            }
            '}' => {
                depth = depth.saturating_sub(1);
            }
            ',' if depth == 1 => {
                expect_key = true;
            }
            ':' if depth == 1 => {
                expect_key = false;
            }
            _ => {}
        }
    }
    None
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let after_colon = find_top_level_key(json, key)?;
    let after_quote = after_colon.strip_prefix('"')?;
    parse_json_string(after_quote)
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let after_colon = find_top_level_key(json, key)?;
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn parse_json_string(after_open: &str) -> Option<String> {
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_open.chars() {
        if escaped {
            match ch {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Some(out),
            c if (c as u32) < 0x20 => return None,
            other => out.push(other),
        }
    }
    None
}

/// Dispatch one line-framed JSON portal request against `broker`.
/// Returns `(json_response_line, should_quit)`.
pub fn dispatch_line(broker: &mut PortalBroker, line: &str) -> (String, bool) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PORTAL_REQUEST_BYTES {
        return (err_json("empty or oversized portal request"), false);
    }
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return (err_json("request must be a JSON object"), false);
    }
    let Some(cmd) = extract_json_string(trimmed, "cmd") else {
        return (err_json("missing 'cmd' field"), false);
    };
    match cmd.as_str() {
        "status" => (
            format!(
                "{{\"ok\":true,\"consents\":{},\"screencast_sessions\":{},\"notifications\":{},\"inhibitors\":{}}}",
                broker.consent.len(),
                broker.screencast.session_count(),
                broker.notifications.len(),
                broker.inhibit.len(),
            ),
            false,
        ),
        "desktop-info" => {
            let mut ifaces = vec![
                PortalBackend::FileChooser.as_str(),
                PortalBackend::OpenUri.as_str(),
                PortalBackend::Notification.as_str(),
                PortalBackend::Settings.as_str(),
                PortalBackend::Inhibit.as_str(),
            ];
            if broker.screencast.screencast_enabled() {
                ifaces.push(PortalBackend::ScreenCast.as_str());
            }
            let iface_json: Vec<String> = ifaces
                .iter()
                .map(|name| format!("\"{}\"", json_escape(name)))
                .collect();
            (
                format!(
                    "{{\"ok\":true,\"bus_name\":\"{}\",\"interfaces\":[{}],\"screencast_enabled\":{},\"audio_handoff_enabled\":{},\"pipewire_socket_configured\":{},\"file_chooser_roots\":{}}}",
                    json_escape(PORTAL_DESKTOP_BUS_NAME),
                    iface_json.join(","),
                    broker.screencast.screencast_enabled(),
                    broker.screencast.audio_handoff_enabled(),
                    broker.screencast.pipewire_socket().is_some(),
                    broker.file_chooser.allowed_roots().len(),
                ),
                false,
            )
        }
        "file-open" | "file-save" => {
            let Some(path) = extract_json_string(trimmed, "path") else {
                return (err_json("missing 'path'"), false);
            };
            let mode = if cmd == "file-open" {
                FileChooserMode::OpenFile
            } else {
                FileChooserMode::SaveFile
            };
            match broker.file_chooser.validate_path(&path, mode) {
                Ok(p) => (
                    format!(
                        "{{\"ok\":true,\"path\":\"{}\"}}",
                        json_escape(&p.to_string_lossy())
                    ),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "screencast-create" => {
            let Some(app_id) = extract_json_string(trimmed, "app_id") else {
                return (err_json("missing 'app_id'"), false);
            };
            let src_raw =
                extract_json_string(trimmed, "source").unwrap_or_else(|| "monitor".into());
            let source = match SourceType::parse(&src_raw) {
                Ok(s) => s,
                Err(e) => return (err_json(&e.to_string()), false),
            };
            match broker
                .screencast
                .create_session(&app_id, source, CursorMode::Metadata)
            {
                Ok(id) => (
                    format!("{{\"ok\":true,\"session_id\":\"{}\"}}", json_escape(&id)),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "screencast-start" => {
            let Some(id) = extract_json_string(trimmed, "session_id") else {
                return (err_json("missing 'session_id'"), false);
            };
            match broker.screencast.start_session(&id, &mut broker.consent) {
                Ok(sess) => {
                    let pw_field = match sess.pipewire_socket.as_deref() {
                        Some(sock) => format!(",\"pipewire_socket\":\"{}\"", json_escape(sock)),
                        None => String::new(),
                    };
                    (
                        format!(
                            "{{\"ok\":true,\"session_id\":\"{}\",\"node_id\":{},\"token\":\"{}\",\"audio_handoff\":{}{pw_field}}}",
                            json_escape(&sess.session_id),
                            sess.pipewire_node_id.unwrap_or(0),
                            json_escape(sess.pipewire_token.as_deref().unwrap_or("")),
                            sess.audio_handoff,
                        ),
                        false,
                    )
                }
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "screencast-close" => {
            let Some(id) = extract_json_string(trimmed, "session_id") else {
                return (err_json("missing 'session_id'"), false);
            };
            match broker.screencast.close_session(&id) {
                Ok(()) => ("{\"ok\":true}".to_string(), false),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "open-uri" => {
            let Some(uri) = extract_json_string(trimmed, "uri") else {
                return (err_json("missing 'uri'"), false);
            };
            match broker.open_uri.open(&uri) {
                Ok(v) => (
                    format!("{{\"ok\":true,\"scheme\":\"{}\"}}", json_escape(&v.scheme)),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "notify-add" => {
            let id = extract_json_string(trimmed, "id").unwrap_or_default();
            let title = extract_json_string(trimmed, "title").unwrap_or_default();
            let body = extract_json_string(trimmed, "body").unwrap_or_default();
            let urg_raw =
                extract_json_string(trimmed, "urgency").unwrap_or_else(|| "normal".into());
            let urgency = match Urgency::parse(&urg_raw) {
                Ok(u) => u,
                Err(e) => return (err_json(&e.to_string()), false),
            };
            match broker.notifications.add(&id, &title, &body, urgency) {
                Ok(e) => (
                    format!("{{\"ok\":true,\"id\":\"{}\"}}", json_escape(&e.id)),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "notify-remove" => {
            let Some(id) = extract_json_string(trimmed, "id") else {
                return (err_json("missing 'id'"), false);
            };
            match broker.notifications.remove(&id) {
                Ok(_) => ("{\"ok\":true}".to_string(), false),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "notify-list" => {
            let items: Vec<String> = broker
                .notifications
                .list()
                .map(|n| {
                    format!(
                        "{{\"id\":\"{}\",\"title\":\"{}\",\"urgency\":\"{}\"}}",
                        json_escape(&n.id),
                        json_escape(&n.title),
                        n.urgency.as_str(),
                    )
                })
                .collect();
            (
                format!("{{\"ok\":true,\"notifications\":[{}]}}", items.join(",")),
                false,
            )
        }
        "settings-read" => {
            let ns = extract_json_string(trimmed, "namespace").unwrap_or_default();
            let key = extract_json_string(trimmed, "key").unwrap_or_default();
            match broker.settings.read(&ns, &key) {
                Ok(val) => (
                    format!("{{\"ok\":true,\"value\":\"{}\"}}", json_escape(&val)),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "inhibit" => {
            let Some(app_id) = extract_json_string(trimmed, "app_id") else {
                return (err_json("missing 'app_id'"), false);
            };
            let flags =
                u32::try_from(extract_json_u64(trimmed, "flags").unwrap_or(0)).unwrap_or(u32::MAX);
            let reason = extract_json_string(trimmed, "reason").unwrap_or_default();
            match broker.inhibit.inhibit(&app_id, flags, &reason) {
                Ok(entry) => (
                    format!("{{\"ok\":true,\"cookie\":{}}}", entry.cookie),
                    false,
                ),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "uninhibit" => {
            let Some(cookie) = extract_json_u64(trimmed, "cookie") else {
                return (err_json("missing 'cookie'"), false);
            };
            match broker.inhibit.uninhibit(cookie) {
                Ok(_) => ("{\"ok\":true}".to_string(), false),
                Err(e) => (err_json(&e.to_string()), false),
            }
        }
        "secret" => {
            let err = PortalBroker::check_fail_closed(PortalBackend::Secret)
                .expect_err("Secret must fail closed");
            (err_json(&err.to_string()), false)
        }
        "account" => {
            let err = PortalBroker::check_fail_closed(PortalBackend::Account)
                .expect_err("Account must fail closed");
            (err_json(&err.to_string()), false)
        }
        "global-shortcuts" => {
            let err = PortalBroker::check_fail_closed(PortalBackend::GlobalShortcuts)
                .expect_err("GlobalShortcuts must fail closed");
            (err_json(&err.to_string()), false)
        }
        "quit" => ("{\"ok\":true,\"action\":\"quit\"}".to_string(), true),
        other => (err_json(&format!("unknown command: {other}")), false),
    }
}

fn err_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(msg))
}

/// Serve hardened Unix IPC requests until `quit` or `max_requests` is reached.
#[cfg(unix)]
pub fn serve_socket(
    socket_path: &Path,
    broker: &mut PortalBroker,
    max_requests: Option<usize>,
    io_timeout: Duration,
) -> Result<usize, PortalError> {
    let listener = bind_hardened_listener(socket_path)?;
    let result = serve_listener(&listener, broker, max_requests, io_timeout);
    let _ = remove_stale_socket(socket_path);
    result
}

/// Serve requests on an already-bound [`UnixListener`].
#[cfg(unix)]
pub fn serve_listener(
    listener: &UnixListener,
    broker: &mut PortalBroker,
    max_requests: Option<usize>,
    io_timeout: Duration,
) -> Result<usize, PortalError> {
    let mut handled = 0usize;
    loop {
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
        let (stream, _) = listener
            .accept()
            .map_err(|err| PortalError::Io(format!("accept failed: {err}")))?;
        let quit = handle_stream(stream, broker, io_timeout).unwrap_or(false);
        handled = handled.saturating_add(1);
        if quit {
            break;
        }
    }
    Ok(handled)
}

#[cfg(unix)]
fn handle_stream(
    stream: UnixStream,
    broker: &mut PortalBroker,
    io_timeout: Duration,
) -> Result<bool, PortalError> {
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let mut writer = stream
        .try_clone()
        .map_err(|err| PortalError::Io(format!("stream clone failed: {err}")))?;
    let max_bytes = (MAX_PORTAL_REQUEST_BYTES as u64).saturating_add(2);
    let mut reader = BufReader::new(stream.take(max_bytes));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|err| PortalError::Io(format!("read failed: {err}")))?;
    if n == 0 {
        return Ok(false);
    }
    let (resp, quit) = dispatch_line(broker, &line);
    writer
        .write_all(resp.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|err| PortalError::Io(format!("write failed: {err}")))?;
    Ok(quit)
}

/// Platform stub where Unix sockets are unavailable.
#[cfg(not(unix))]
pub fn serve_socket(
    _socket_path: &Path,
    _broker: &mut PortalBroker,
    _max_requests: Option<usize>,
    _io_timeout: Duration,
) -> Result<usize, PortalError> {
    Err(PortalError::Io("unix sockets unsupported".into()))
}

/// Structured result produced by headless `--self-check`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortalSelfCheck {
    /// True when every self-check invariant passed.
    pub ok: bool,
    /// True when socket path hygiene passed positive and negative checks.
    pub socket_hygiene: bool,
    /// Interfaces verified (`(name, enabled_default, check_ok)`).
    pub interfaces: Vec<(&'static str, bool, bool)>,
    /// Number of enabled default portal interfaces verified.
    pub enabled_count: usize,
    /// Number of fail-closed portal interfaces verified.
    pub fail_closed_count: usize,
    /// Total passing assertions.
    pub checks_passed: usize,
    /// Total failing assertions.
    pub checks_failed: usize,
}

impl PortalSelfCheck {
    /// Serialize the self-check result as compact RFC-8259 JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut ifaces = String::from("[");
        for (idx, (name, enabled, ok)) in self.interfaces.iter().enumerate() {
            if idx > 0 {
                ifaces.push(',');
            }
            ifaces.push_str(&format!(
                "{{\"name\":\"{}\",\"enabled\":{enabled},\"ok\":{ok}}}",
                json_escape(name)
            ));
        }
        ifaces.push(']');
        format!(
            "{{\"schema\":\"elysian-xdg-portal-self-check/v1\",\"ok\":{},\"socket_hygiene\":{},\"interfaces\":{ifaces},\"enabled_count\":{},\"fail_closed_count\":{},\"checks_passed\":{},\"checks_failed\":{}}}",
            self.ok,
            self.socket_hygiene,
            self.enabled_count,
            self.fail_closed_count,
            self.checks_passed,
            self.checks_failed
        )
    }
}

/// Run headless portal verification without requiring a display server or socket bind.
#[must_use]
pub fn run_self_check(socket_path: &str, allowed_roots: &[std::path::PathBuf]) -> PortalSelfCheck {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut record = |cond: bool| {
        if cond {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        cond
    };

    let too_long = format!("/{}", "p".repeat(MAX_SUN_PATH_BYTES));
    let sock_ok = record(validate_socket_path(socket_path).is_ok())
        && record(validate_socket_path("portal.sock").is_err())
        && record(validate_socket_path("/run/../etc/evil.sock").is_err())
        && record(validate_socket_path("/run/bad\nsock").is_err())
        && record(validate_socket_path("/run/a\\b.sock").is_err())
        && record(validate_socket_path(&too_long).is_err());

    let mut broker = PortalBroker::new(allowed_roots.to_vec(), None);
    let mut interfaces = Vec::new();
    let mut enabled_count = 0usize;
    let mut fail_closed_count = 0usize;

    let all_backends = [
        PortalBackend::FileChooser,
        PortalBackend::ScreenCast,
        PortalBackend::OpenUri,
        PortalBackend::Notification,
        PortalBackend::Settings,
        PortalBackend::Inhibit,
        PortalBackend::Secret,
        PortalBackend::Account,
        PortalBackend::GlobalShortcuts,
    ];

    for backend in all_backends {
        let enabled = backend.is_enabled_default();
        let ok = if enabled {
            enabled_count = enabled_count.saturating_add(1);
            let check = match backend {
                PortalBackend::FileChooser => {
                    let (r, _) =
                        dispatch_line(&mut broker, r#"{"cmd":"file-open","path":"/etc/passwd"}"#);
                    r.contains("\"ok\":false")
                }
                PortalBackend::ScreenCast => {
                    let (r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"screencast-create","app_id":"selfcheck","source":"monitor"}"#,
                    );
                    r.contains("\"ok\":true")
                }
                PortalBackend::OpenUri => {
                    let (ok_r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"open-uri","uri":"https://example.org"}"#,
                    );
                    let (bad_r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"open-uri","uri":"javascript:alert(1)"}"#,
                    );
                    ok_r.contains("\"ok\":true") && bad_r.contains("\"ok\":false")
                }
                PortalBackend::Notification => {
                    let (add_r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"notify-add","id":"n1","title":"Check","body":"ok","urgency":"normal"}"#,
                    );
                    let (rm_r, _) =
                        dispatch_line(&mut broker, r#"{"cmd":"notify-remove","id":"n1"}"#);
                    add_r.contains("\"ok\":true") && rm_r.contains("\"ok\":true")
                }
                PortalBackend::Settings => {
                    let (r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"settings-read","namespace":"org.freedesktop.appearance","key":"color-scheme"}"#,
                    );
                    let (rm_r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"settings-read","namespace":"org.freedesktop.appearance","key":"reduced-motion"}"#,
                    );
                    let (denied_r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"settings-read","namespace":"org.freedesktop.secrets","key":"master-key"}"#,
                    );
                    r.contains("\"ok\":true")
                        && rm_r.contains("\"ok\":true")
                        && denied_r.contains("\"ok\":false")
                }
                PortalBackend::Inhibit => {
                    let (r, _) = dispatch_line(
                        &mut broker,
                        r#"{"cmd":"inhibit","app_id":"selfcheck","flags":4,"reason":"check"}"#,
                    );
                    r.contains("\"ok\":true")
                }
                _ => false,
            };
            record(check && PortalBroker::check_fail_closed(backend).is_ok())
        } else {
            fail_closed_count = fail_closed_count.saturating_add(1);
            let cmd = match backend {
                PortalBackend::Secret => r#"{"cmd":"secret"}"#,
                PortalBackend::Account => r#"{"cmd":"account"}"#,
                PortalBackend::GlobalShortcuts => r#"{"cmd":"global-shortcuts"}"#,
                _ => "",
            };
            let (r, _) = dispatch_line(&mut broker, cmd);
            record(
                matches!(
                    PortalBroker::check_fail_closed(backend),
                    Err(PortalError::DeniedFailClosed(_))
                ) && r.contains("\"ok\":false"),
            )
        };
        interfaces.push((backend.as_str(), enabled, ok));
    }

    let (status_r, _) = dispatch_line(&mut broker, r#"{"cmd":"status"}"#);
    record(status_r.contains("\"ok\":true"));

    PortalSelfCheck {
        ok: failed == 0,
        socket_hygiene: sock_ok,
        interfaces,
        enabled_count,
        fail_closed_count,
        checks_passed: passed,
        checks_failed: failed,
    }
}
