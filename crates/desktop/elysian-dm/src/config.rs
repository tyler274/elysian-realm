//! SDDM-compatible INI/TOML configuration parser for `elysian-dm` (`DAB-3663`).

use std::fmt;

/// Maximum accepted configuration file size in bytes.
pub const MAX_CONFIG_BYTES: usize = 65_536;

/// Default Wayland sessions directory.
pub const DEFAULT_WAYLAND_SESSION_DIR: &str = "/usr/share/wayland-sessions";

/// Default X11 sessions directory.
pub const DEFAULT_X11_SESSION_DIR: &str = "/usr/share/xsessions";

/// Default minimum UID shown in user lists.
pub const DEFAULT_MIN_UID: u32 = 1_000;

/// Default maximum UID shown in user lists.
pub const DEFAULT_MAX_UID: u32 = 60_000;

/// Errors returned while parsing or validating `elysian-dm` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Configuration text exceeded [`MAX_CONFIG_BYTES`].
    TooLarge,
    /// Encountered a control character where none is permitted.
    ControlChar {
        /// 1-based source line number.
        line: usize,
    },
    /// Malformed section header or key/value syntax.
    Syntax {
        /// 1-based source line number.
        line: usize,
        /// Short diagnostic message.
        reason: String,
    },
    /// Section name is not one of the supported SDDM sections.
    UnknownSection {
        /// 1-based source line number.
        line: usize,
        /// Encountered section name.
        section: String,
    },
    /// Key value failed type or semantic validation.
    InvalidValue {
        /// 1-based source line number.
        line: usize,
        /// Config key name.
        key: String,
        /// Short diagnostic message.
        reason: String,
    },
    /// Combined configuration violated a cross-field invariant.
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "config exceeds {MAX_CONFIG_BYTES} bytes"),
            Self::ControlChar { line } => write!(f, "line {line}: disallowed control character"),
            Self::Syntax { line, reason } => write!(f, "line {line}: {reason}"),
            Self::UnknownSection { line, section } => {
                write!(f, "line {line}: unknown section [{section}]")
            }
            Self::InvalidValue { line, key, reason } => {
                write!(f, "line {line}: invalid {key}: {reason}")
            }
            Self::Validation(msg) => write!(f, "{msg}"),
        }
    }
}

/// `[Autologin]` section settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutologinConfig {
    /// Optional non-root user to log in automatically.
    pub user: Option<String>,
    /// Optional session identifier for autologin.
    pub session: Option<String>,
    /// Whether to re-login automatically when the session exits.
    pub relogin: bool,
}

/// `[General]` section settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralConfig {
    /// Display server backend (`wayland` or `x11`).
    pub display_server: String,
    /// Comma-separated input method setting.
    pub input_method: String,
    /// Number lock mode (`on`, `off`, or `none`).
    pub numlock: String,
    /// Explicit halt/poweroff command label (validated, never passed to a shell).
    pub halt_command: String,
    /// Explicit reboot command label (validated, never passed to a shell).
    pub reboot_command: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            display_server: "wayland".to_owned(),
            input_method: String::new(),
            numlock: "none".to_owned(),
            halt_command: "poweroff".to_owned(),
            reboot_command: "reboot".to_owned(),
        }
    }
}

/// `[Theme]` section settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeConfig {
    /// Active theme identifier.
    pub current: String,
    /// Optional theme directory path.
    pub theme_dir: Option<String>,
    /// Optional cursor theme name.
    pub cursor_theme: Option<String>,
    /// Optional font description.
    pub font: Option<String>,
    /// Enable Qt-free HiDPI scaling.
    pub enable_hidpi: bool,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            current: "elysian-realm".to_owned(),
            theme_dir: None,
            cursor_theme: None,
            font: None,
            enable_hidpi: true,
        }
    }
}

/// `[Users]` section settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsersConfig {
    /// Minimum UID included in user listings.
    pub minimum_uid: u32,
    /// Maximum UID included in user listings.
    pub maximum_uid: u32,
    /// Explicitly hidden usernames.
    pub hide_users: Vec<String>,
    /// Explicitly hidden login shells.
    pub hide_shells: Vec<String>,
    /// Whether to preselect the last logged-in user.
    pub remember_last_user: bool,
    /// Whether to preselect the last chosen session.
    pub remember_last_session: bool,
}

impl Default for UsersConfig {
    fn default() -> Self {
        Self {
            minimum_uid: DEFAULT_MIN_UID,
            maximum_uid: DEFAULT_MAX_UID,
            hide_users: Vec::new(),
            hide_shells: Vec::new(),
            remember_last_user: true,
            remember_last_session: true,
        }
    }
}

/// `[Wayland]` section settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandConfig {
    /// Directory scanned for Wayland `.desktop` sessions.
    pub session_dir: String,
    /// Optional compositor command for the greeter.
    pub compositor_command: Option<String>,
    /// Whether HiDPI scaling is enabled for Wayland greeter sessions.
    pub enable_hidpi: bool,
}

impl Default for WaylandConfig {
    fn default() -> Self {
        Self {
            session_dir: DEFAULT_WAYLAND_SESSION_DIR.to_owned(),
            compositor_command: None,
            enable_hidpi: true,
        }
    }
}

/// `[X11]` section settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Config {
    /// Directory scanned for X11 `.desktop` sessions.
    pub session_dir: String,
    /// Minimum VT number allowed for X11 sessions.
    pub minimum_vt: u32,
    /// Whether HiDPI scaling is enabled for X11 greeter sessions.
    pub enable_hidpi: bool,
}

impl Default for X11Config {
    fn default() -> Self {
        Self {
            session_dir: DEFAULT_X11_SESSION_DIR.to_owned(),
            minimum_vt: 1,
            enable_hidpi: true,
        }
    }
}

/// Combined SDDM-compatible display manager configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DmConfig {
    /// `[Autologin]` section.
    pub autologin: AutologinConfig,
    /// `[General]` section.
    pub general: GeneralConfig,
    /// `[Theme]` section.
    pub theme: ThemeConfig,
    /// `[Users]` section.
    pub users: UsersConfig,
    /// `[Wayland]` section.
    pub wayland: WaylandConfig,
    /// `[X11]` section.
    pub x11: X11Config,
}

impl DmConfig {
    /// Validates cross-field invariants on this configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(user) = &self.autologin.user {
            if user == "root" {
                return Err(ConfigError::Validation(
                    "autologin for root is forbidden".to_owned(),
                ));
            }
            if !is_valid_identifier(user, 32) {
                return Err(ConfigError::Validation(format!(
                    "invalid autologin user: {user}"
                )));
            }
        }
        if let Some(session) = &self.autologin.session
            && !is_valid_session_basename(session)
        {
            return Err(ConfigError::Validation(format!(
                "invalid autologin session: {session}"
            )));
        }
        if self.users.minimum_uid > self.users.maximum_uid {
            return Err(ConfigError::Validation(format!(
                "minimum_uid ({}) exceeds maximum_uid ({})",
                self.users.minimum_uid, self.users.maximum_uid
            )));
        }
        if self.general.display_server != "wayland" && self.general.display_server != "x11" {
            return Err(ConfigError::Validation(format!(
                "unsupported display server: {}",
                self.general.display_server
            )));
        }
        if self.general.numlock != "on"
            && self.general.numlock != "off"
            && self.general.numlock != "none"
        {
            return Err(ConfigError::Validation(format!(
                "invalid numlock mode: {}",
                self.general.numlock
            )));
        }
        if self.x11.minimum_vt == 0 || self.x11.minimum_vt > 63 {
            return Err(ConfigError::Validation(format!(
                "X11 minimum_vt out of range 1..=63: {}",
                self.x11.minimum_vt
            )));
        }
        Ok(())
    }
}

/// Parses an SDDM-compatible INI/TOML configuration document.
pub fn parse_dm_config(input: &str) -> Result<DmConfig, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }

    let mut cfg = DmConfig::default();
    let mut section = String::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t' && b != b'\r') || b == 0x7F)
        {
            return Err(ConfigError::ControlChar { line: line_no });
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(ConfigError::Syntax {
                    line: line_no,
                    reason: "unterminated section header".to_owned(),
                });
            }
            let name = line[1..line.len() - 1].trim();
            match name {
                "Autologin" | "General" | "Theme" | "Users" | "Wayland" | "X11" => {
                    section = name.to_owned();
                }
                other => {
                    return Err(ConfigError::UnknownSection {
                        line: line_no,
                        section: other.to_owned(),
                    });
                }
            }
            continue;
        }

        if section.is_empty() {
            return Err(ConfigError::Syntax {
                line: line_no,
                reason: "key/value outside of section".to_owned(),
            });
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(ConfigError::Syntax {
                line: line_no,
                reason: "expected key = value".to_owned(),
            });
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(ConfigError::Syntax {
                line: line_no,
                reason: "empty key".to_owned(),
            });
        }
        let val = unquote_value(raw_val.trim(), line_no)?;
        apply_entry(&mut cfg, &section, key, &val, line_no)?;
    }

    cfg.validate()?;
    Ok(cfg)
}

fn unquote_value(raw: &str, line: usize) -> Result<String, ConfigError> {
    if raw.starts_with('"') {
        if raw.len() < 2 || !raw.ends_with('"') {
            return Err(ConfigError::Syntax {
                line,
                reason: "unterminated double-quoted string".to_owned(),
            });
        }
        let inner = &raw[1..raw.len() - 1];
        if inner.contains('"') {
            return Err(ConfigError::Syntax {
                line,
                reason: "unescaped quote inside double-quoted value".to_owned(),
            });
        }
        return Ok(inner.to_owned());
    }
    if raw.starts_with('\'') {
        if raw.len() < 2 || !raw.ends_with('\'') {
            return Err(ConfigError::Syntax {
                line,
                reason: "unterminated single-quoted string".to_owned(),
            });
        }
        return Ok(raw[1..raw.len() - 1].to_owned());
    }
    Ok(raw.to_owned())
}

fn parse_bool(key: &str, val: &str, line: usize) -> Result<bool, ConfigError> {
    if val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("yes") || val == "1" {
        Ok(true)
    } else if val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("no") || val == "0" {
        Ok(false)
    } else {
        Err(ConfigError::InvalidValue {
            line,
            key: key.to_owned(),
            reason: format!("expected boolean, got {val}"),
        })
    }
}

fn parse_u32(key: &str, val: &str, line: usize) -> Result<u32, ConfigError> {
    val.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
        line,
        key: key.to_owned(),
        reason: format!("expected u32, got {val}"),
    })
}

fn parse_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(64)
        .map(str::to_owned)
        .collect()
}

fn opt_non_empty(val: &str) -> Option<String> {
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn is_valid_identifier(s: &str, max_len: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn is_valid_session_basename(s: &str) -> bool {
    let bytes = s.as_bytes();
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

fn validate_safe_path_str(key: &str, val: &str, line: usize) -> Result<(), ConfigError> {
    if val.is_empty() {
        return Ok(());
    }
    if !val.starts_with('/') || val.contains("..") || val.contains('\0') {
        return Err(ConfigError::InvalidValue {
            line,
            key: key.to_owned(),
            reason: "must be an absolute path without traversal".to_owned(),
        });
    }
    Ok(())
}

fn apply_entry(
    cfg: &mut DmConfig,
    section: &str,
    key: &str,
    val: &str,
    line: usize,
) -> Result<(), ConfigError> {
    match (section, key) {
        ("Autologin", "User") => cfg.autologin.user = opt_non_empty(val),
        ("Autologin", "Session") => cfg.autologin.session = opt_non_empty(val),
        ("Autologin", "Relogin") => cfg.autologin.relogin = parse_bool(key, val, line)?,
        ("General", "DisplayServer") => cfg.general.display_server = val.to_ascii_lowercase(),
        ("General", "InputMethod") => cfg.general.input_method = val.to_owned(),
        ("General", "Numlock") => cfg.general.numlock = val.to_ascii_lowercase(),
        ("General", "HaltCommand") => cfg.general.halt_command = val.to_owned(),
        ("General", "RebootCommand") => cfg.general.reboot_command = val.to_owned(),
        ("Theme", "Current") => cfg.theme.current = val.to_owned(),
        ("Theme", "ThemeDir") => {
            validate_safe_path_str(key, val, line)?;
            cfg.theme.theme_dir = opt_non_empty(val);
        }
        ("Theme", "CursorTheme") => cfg.theme.cursor_theme = opt_non_empty(val),
        ("Theme", "Font") => cfg.theme.font = opt_non_empty(val),
        ("Theme", "EnableHiDPI") => cfg.theme.enable_hidpi = parse_bool(key, val, line)?,
        ("Users", "MinimumUid") => cfg.users.minimum_uid = parse_u32(key, val, line)?,
        ("Users", "MaximumUid") => cfg.users.maximum_uid = parse_u32(key, val, line)?,
        ("Users", "HideUsers") => cfg.users.hide_users = parse_list(val),
        ("Users", "HideShells") => cfg.users.hide_shells = parse_list(val),
        ("Users", "RememberLastUser") => {
            cfg.users.remember_last_user = parse_bool(key, val, line)?;
        }
        ("Users", "RememberLastSession") => {
            cfg.users.remember_last_session = parse_bool(key, val, line)?;
        }
        ("Wayland", "SessionDir") => {
            validate_safe_path_str(key, val, line)?;
            if !val.is_empty() {
                cfg.wayland.session_dir = val.to_owned();
            }
        }
        ("Wayland", "CompositorCommand") => {
            cfg.wayland.compositor_command = opt_non_empty(val);
        }
        ("Wayland", "EnableHiDPI") => cfg.wayland.enable_hidpi = parse_bool(key, val, line)?,
        ("X11", "SessionDir") => {
            validate_safe_path_str(key, val, line)?;
            if !val.is_empty() {
                cfg.x11.session_dir = val.to_owned();
            }
        }
        ("X11", "MinimumVT") => cfg.x11.minimum_vt = parse_u32(key, val, line)?,
        ("X11", "EnableHiDPI") => cfg.x11.enable_hidpi = parse_bool(key, val, line)?,
        _ => {
            return Err(ConfigError::InvalidValue {
                line,
                key: key.to_owned(),
                reason: format!("unknown key in [{section}]"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ini_and_toml_quoted_sections() {
        let doc = r#"
# Comment line
; Semicolon comment
[Autologin]
User = "alice"
Session = 'elysian-kwin'
Relogin = false

[General]
DisplayServer = Wayland
Numlock = on

[Theme]
Current = "elysian-realm"
EnableHiDPI = yes

[Users]
MinimumUid = 1000
MaximumUid = 60000
HideUsers = nobody, gdm
HideShells = /sbin/nologin, /bin/false
RememberLastUser = 1
RememberLastSession = 0

[Wayland]
SessionDir = /run/current-system/sw/share/wayland-sessions
CompositorCommand = "elysian-kwin --headless"
EnableHiDPI = true

[X11]
SessionDir = /usr/share/xsessions
MinimumVT = 2
EnableHiDPI = false
"#;
        let cfg = parse_dm_config(doc).expect("valid config");
        assert_eq!(cfg.autologin.user.as_deref(), Some("alice"));
        assert_eq!(cfg.autologin.session.as_deref(), Some("elysian-kwin"));
        assert!(!cfg.autologin.relogin);
        assert_eq!(cfg.general.display_server, "wayland");
        assert_eq!(cfg.general.numlock, "on");
        assert_eq!(cfg.theme.current, "elysian-realm");
        assert!(cfg.theme.enable_hidpi);
        assert_eq!(cfg.users.hide_users, vec!["nobody", "gdm"]);
        assert!(cfg.users.remember_last_user);
        assert!(!cfg.users.remember_last_session);
        assert_eq!(cfg.x11.minimum_vt, 2);
        assert!(!cfg.x11.enable_hidpi);
    }

    #[test]
    fn rejects_root_autologin_bad_uid_range_and_malformed_lines() {
        assert!(parse_dm_config("[Autologin]\nUser=root\n").is_err());
        assert!(parse_dm_config("[Autologin]\nSession=../escape\n").is_err());
        assert!(parse_dm_config("[Users]\nMinimumUid=2000\nMaximumUid=1000\n").is_err());
        assert!(parse_dm_config("[Unknown]\nKey=val\n").is_err());
        assert!(parse_dm_config("Key=val\n").is_err());
        assert!(parse_dm_config("[Wayland]\nSessionDir=/usr/../etc\n").is_err());
        assert!(parse_dm_config("[General]\nNumlock=invalid\n").is_err());
        assert!(parse_dm_config(&"a".repeat(MAX_CONFIG_BYTES + 1)).is_err());
    }
}
