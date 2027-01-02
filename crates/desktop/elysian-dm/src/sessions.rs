//! XDG `.desktop` session scanner with strict traversal and metacharacter guards (`DAB-3663`).

use std::fmt;
use std::fs;
use std::path::Path;

/// Maximum `.desktop` files accepted from a single directory scan.
pub const MAX_SCANNED_SESSIONS: usize = 64;

/// Maximum size in bytes of a single `.desktop` session file.
pub const MAX_DESKTOP_FILE_BYTES: usize = 16_384;

/// Display session protocol kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// Wayland session (`wayland-sessions`).
    Wayland,
    /// X11 session (`xsessions`).
    X11,
}

impl SessionKind {
    /// Returns the lowercase wire name for this session kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wayland => "wayland",
            Self::X11 => "x11",
        }
    }
}

/// Validated desktop session descriptor exposed to the greeter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    /// Filename stem identifier (for example `elysian-kwin`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Validated command line (free of shell metacharacters and traversal).
    pub exec: String,
    /// Optional binary probe path.
    pub try_exec: Option<String>,
    /// Optional semicolon-separated desktop names.
    pub desktop_names: Vec<String>,
    /// Protocol kind.
    pub kind: SessionKind,
    /// Optional description text.
    pub comment: Option<String>,
}

/// Errors returned while scanning or validating `.desktop` session files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// Session file is explicitly hidden (`Hidden=true` or `NoDisplay=true`).
    Hidden,
    /// Session identifier, exec line, or field failed validation.
    Invalid(String),
    /// Directory or entry violated symlink/type safety rules.
    UnsafePath(String),
    /// Underlying filesystem error message.
    Io(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hidden => write!(f, "session is hidden"),
            Self::Invalid(msg) => write!(f, "invalid session: {msg}"),
            Self::UnsafePath(msg) => write!(f, "unsafe session path: {msg}"),
            Self::Io(msg) => write!(f, "session io error: {msg}"),
        }
    }
}

/// Validates a session identifier basename (`[A-Za-z0-9._-]`, 1..=64 bytes, no leading `.` or `-`).
#[must_use]
pub fn is_valid_session_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
}

/// Validates an `Exec` or `TryExec` string, rejecting shell metacharacters and traversal.
#[must_use]
pub fn is_safe_exec_line(exec: &str) -> bool {
    let trimmed = exec.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    for b in trimmed.bytes() {
        if b < 0x20 || b == 0x7F {
            return false;
        }
        if matches!(
            b,
            b';' | b'&'
                | b'|'
                | b'`'
                | b'$'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'\\'
                | b'*'
                | b'?'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'!'
                | b'"'
                | b'\''
        ) {
            return false;
        }
    }
    for token in trimmed.split_whitespace() {
        if token == ".."
            || token.starts_with("../")
            || token.ends_with("/..")
            || token.contains("/../")
        {
            return false;
        }
    }
    true
}

fn is_safe_display_text(text: &str) -> bool {
    text.len() <= 256 && !text.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Parses and validates a single XDG `.desktop` session entry.
pub fn parse_desktop_session(
    id: &str,
    kind: SessionKind,
    content: &str,
) -> Result<SessionEntry, SessionError> {
    if !is_valid_session_id(id) {
        return Err(SessionError::Invalid(format!("invalid session id: {id}")));
    }
    if content.len() > MAX_DESKTOP_FILE_BYTES {
        return Err(SessionError::Invalid(format!(
            "session file exceeds {MAX_DESKTOP_FILE_BYTES} bytes"
        )));
    }

    let mut in_desktop_entry = false;
    let mut entry_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut try_exec: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut desktop_names: Vec<String> = Vec::new();
    let mut hidden = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = &line[1..line.len() - 1] == "Desktop Entry";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if !is_safe_display_text(val) {
            return Err(SessionError::Invalid(format!(
                "disallowed control byte or oversized value for {key}"
            )));
        }
        match key {
            "Type" => entry_type = Some(val.to_owned()),
            "Name" => name = Some(val.to_owned()),
            "Exec" => exec = Some(val.to_owned()),
            "TryExec" => {
                if !val.is_empty() {
                    try_exec = Some(val.to_owned());
                }
            }
            "Comment" => {
                if !val.is_empty() {
                    comment = Some(val.to_owned());
                }
            }
            "DesktopNames" => {
                desktop_names = val
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .take(16)
                    .map(str::to_owned)
                    .collect();
            }
            "Hidden" | "NoDisplay" => {
                if val.eq_ignore_ascii_case("true") {
                    hidden = true;
                }
            }
            _ => {}
        }
    }

    if hidden {
        return Err(SessionError::Hidden);
    }
    if let Some(ty) = entry_type
        && ty != "Application"
    {
        return Err(SessionError::Invalid(format!(
            "unsupported desktop entry Type={ty}"
        )));
    }
    let name = name
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SessionError::Invalid("missing Name field".to_owned()))?;
    let exec = exec
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SessionError::Invalid("missing Exec field".to_owned()))?;
    if !is_safe_exec_line(&exec) {
        return Err(SessionError::Invalid(format!(
            "unsafe Exec line rejected: {exec}"
        )));
    }
    if let Some(te) = &try_exec
        && !is_safe_exec_line(te)
    {
        return Err(SessionError::Invalid(format!(
            "unsafe TryExec line rejected: {te}"
        )));
    }

    Ok(SessionEntry {
        id: id.to_owned(),
        name,
        exec,
        try_exec,
        desktop_names,
        kind,
        comment,
    })
}

/// Scans a non-symlink directory for valid `.desktop` session files.
pub fn scan_session_dir(dir: &Path, kind: SessionKind) -> Result<Vec<SessionEntry>, SessionError> {
    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|e| SessionError::Io(format!("stat {}: {e}", dir.display())))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(SessionError::UnsafePath(format!(
            "session dir is not a real directory: {}",
            dir.display()
        )));
    }

    let mut sessions = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| SessionError::Io(format!("read_dir {}: {e}", dir.display())))?;
    for item in entries {
        if sessions.len() >= MAX_SCANNED_SESSIONS {
            break;
        }
        let item = item.map_err(|e| SessionError::Io(format!("dir entry error: {e}")))?;
        let path = item.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| SessionError::Io(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(id) = file_name.strip_suffix(".desktop") else {
            continue;
        };
        if meta.len() > MAX_DESKTOP_FILE_BYTES as u64 {
            continue;
        }
        let content = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => continue,
        };
        if let Ok(entry) = parse_desktop_session(id, kind, &content) {
            sessions.push(entry);
        }
    }

    sessions.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(sessions)
}

/// Resolves the preferred session id, or falls back to the first available session.
#[must_use]
pub fn resolve_default_session<'a>(
    sessions: &'a [SessionEntry],
    preferred: Option<&str>,
) -> Option<&'a SessionEntry> {
    if let Some(pref) = preferred
        && let Some(found) = sessions.iter().find(|s| s.id == pref)
    {
        return Some(found);
    }
    sessions.first()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("edm-sess-{label}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&p)
                .expect("create dir");
            Self(p)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_valid_session_and_rejects_injection_or_traversal() {
        let valid = "[Desktop Entry]\nType=Application\nName=Elysian KWin\nExec=/usr/bin/elysian-kwin --wayland\nDesktopNames=KDE;Elysian\n";
        let entry = parse_desktop_session("elysian-kwin", SessionKind::Wayland, valid)
            .expect("valid desktop");
        assert_eq!(entry.id, "elysian-kwin");
        assert_eq!(entry.kind, SessionKind::Wayland);
        assert_eq!(entry.desktop_names, vec!["KDE", "Elysian"]);

        for bad_exec in [
            "/bin/sh -c id; reboot",
            "kwin $(whoami)",
            "kwin `id`",
            "kwin | cat",
            "kwin && echo hi",
            "/usr/bin/../../bin/sh",
            "kwin\nevil",
        ] {
            let doc = format!("[Desktop Entry]\nType=Application\nName=Bad\nExec={bad_exec}\n");
            assert!(
                parse_desktop_session("bad", SessionKind::Wayland, &doc).is_err(),
                "expected rejection for {bad_exec}"
            );
        }

        assert!(parse_desktop_session("../escape", SessionKind::Wayland, valid).is_err());
        let hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=true\nHidden=true\n";
        assert_eq!(
            parse_desktop_session("hid", SessionKind::X11, hidden),
            Err(SessionError::Hidden)
        );
    }

    #[test]
    fn scan_session_dir_skips_symlinks_and_sorts() {
        let dir = TestDir::new("scan");
        fs::write(
            dir.0.join("z-last.desktop"),
            "[Desktop Entry]\nType=Application\nName=Last\nExec=/usr/bin/last\n",
        )
        .expect("write z");
        fs::write(
            dir.0.join("a-first.desktop"),
            "[Desktop Entry]\nType=Application\nName=First\nExec=/usr/bin/first\n",
        )
        .expect("write a");
        let outside = dir.0.join("outside.txt");
        fs::write(
            &outside,
            "[Desktop Entry]\nType=Application\nName=Sym\nExec=/usr/bin/sym\n",
        )
        .expect("write outside");
        symlink(&outside, dir.0.join("sym.desktop")).expect("create symlink");

        let found = scan_session_dir(&dir.0, SessionKind::Wayland).expect("scan ok");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "a-first");
        assert_eq!(found[1].id, "z-last");
        assert_eq!(
            resolve_default_session(&found, Some("z-last")).map(|s| s.id.as_str()),
            Some("z-last")
        );
    }
}
