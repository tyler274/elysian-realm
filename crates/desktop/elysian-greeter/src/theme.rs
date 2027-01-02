//! Sandboxed theme manifest parser with the Elysian Realm / Miss Pink Elf
//! default palette. Rejects symlinks, traversal paths, oversized files, and
//! executable/scripting directives.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path};

use crate::MAX_THEME_BYTES;

/// Default theme manifest filename inside `--theme-dir`.
pub const THEME_MANIFEST_FILE: &str = "theme.toml";

/// Maximum allowed length of a theme display name or font family string.
pub const MAX_THEME_TEXT_BYTES: usize = 64;

/// Allowed image extensions for optional relative wallpaper assets.
const ALLOWED_IMAGE_EXTS: &[&str] = &["png", "jpg", "jpeg", "webp", "ppm"];

/// Errors returned when parsing or loading a greeter theme manifest.
#[derive(Debug)]
pub enum ThemeError {
    /// Filesystem I/O failure.
    Io(io::Error),
    /// Manifest exceeds [`MAX_THEME_BYTES`].
    TooLarge,
    /// Path or asset rejected due to symlink, non-regular file, or traversal.
    UnsafePath(&'static str),
    /// Forbidden key such as `exec`, `command`, `script`, or `qml`.
    ForbiddenDirective(&'static str),
    /// Syntax error, invalid hex color, or out-of-range numeric setting.
    InvalidManifest(&'static str),
}

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "theme I/O error: {err}"),
            Self::TooLarge => write!(f, "theme manifest exceeds {MAX_THEME_BYTES} bytes"),
            Self::UnsafePath(msg) => write!(f, "unsafe theme path: {msg}"),
            Self::ForbiddenDirective(msg) => write!(f, "forbidden theme directive: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid theme manifest: {msg}"),
        }
    }
}

impl std::error::Error for ThemeError {}

impl From<io::Error> for ThemeError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Straight-alpha sRGB color (`0..=255` per channel).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RgbaColor {
    /// Red channel.
    pub r: u8,
    /// Green channel.
    pub g: u8,
    /// Blue channel.
    pub b: u8,
    /// Alpha channel (`255` opaque).
    pub a: u8,
}

impl RgbaColor {
    /// Construct an opaque color from RGB channels.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Parse `#RRGGBB` or `#RRGGBBAA` hexadecimal color notation.
    #[must_use]
    pub fn parse_hex(raw: &str) -> Option<Self> {
        let hex = raw.strip_prefix('#')?;
        let bytes = hex.as_bytes();
        let parse_pair = |hi: u8, lo: u8| -> Option<u8> {
            let h = hex_nibble(hi)?;
            let l = hex_nibble(lo)?;
            Some((h << 4) | l)
        };
        match bytes.len() {
            6 => Some(Self {
                r: parse_pair(bytes[0], bytes[1])?,
                g: parse_pair(bytes[2], bytes[3])?,
                b: parse_pair(bytes[4], bytes[5])?,
                a: 255,
            }),
            8 => Some(Self {
                r: parse_pair(bytes[0], bytes[1])?,
                g: parse_pair(bytes[2], bytes[3])?,
                b: parse_pair(bytes[4], bytes[5])?,
                a: parse_pair(bytes[6], bytes[7])?,
            }),
            _ => None,
        }
    }

    /// Format as lowercase `#rrggbbaa` hexadecimal notation.
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Complete greeter color palette.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Palette {
    /// Full-screen background color.
    pub background: RgbaColor,
    /// Login card surface color.
    pub surface: RgbaColor,
    /// Input field fill color.
    pub input_bg: RgbaColor,
    /// Primary accent color.
    pub accent: RgbaColor,
    /// Primary text color.
    pub text: RgbaColor,
    /// Secondary/hint text color.
    pub text_muted: RgbaColor,
    /// Error banner text/border color.
    pub error: RgbaColor,
    /// Success status color.
    pub success: RgbaColor,
    /// Active keyboard focus ring color.
    pub focus_ring: RgbaColor,
}

impl Palette {
    /// Default Elysian Realm / Miss Pink Elf luminous sakura-on-twilight palette.
    #[must_use]
    pub const fn elysian_realm() -> Self {
        Self {
            background: RgbaColor::rgb(0x1a, 0x10, 0x24),
            surface: RgbaColor {
                r: 0x2a,
                g: 0x1b,
                b: 0x38,
                a: 0xe6,
            },
            input_bg: RgbaColor::rgb(0x36, 0x24, 0x47),
            accent: RgbaColor::rgb(0xf4, 0xa6, 0xc1),
            text: RgbaColor::rgb(0xf8, 0xf0, 0xf5),
            text_muted: RgbaColor::rgb(0xb8, 0xa3, 0xc7),
            error: RgbaColor::rgb(0xff, 0x6b, 0x8b),
            success: RgbaColor::rgb(0x7c, 0xe3, 0xb5),
            focus_ring: RgbaColor::rgb(0xff, 0xd1, 0xe3),
        }
    }

    /// High-contrast accessibility override palette.
    #[must_use]
    pub const fn high_contrast() -> Self {
        Self {
            background: RgbaColor::rgb(0x00, 0x00, 0x00),
            surface: RgbaColor::rgb(0x12, 0x12, 0x12),
            input_bg: RgbaColor::rgb(0x00, 0x00, 0x00),
            accent: RgbaColor::rgb(0xff, 0xff, 0x00),
            text: RgbaColor::rgb(0xff, 0xff, 0xff),
            text_muted: RgbaColor::rgb(0xe0, 0xe0, 0xe0),
            error: RgbaColor::rgb(0xff, 0x55, 0x55),
            success: RgbaColor::rgb(0x55, 0xff, 0x99),
            focus_ring: RgbaColor::rgb(0xff, 0xff, 0x00),
        }
    }
}

/// Validated, sandboxed greeter theme manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThemeManifest {
    /// Human-readable theme name.
    pub name: String,
    /// Font family label.
    pub font_family: String,
    /// Logical base font size in pixels (`8..=72`).
    pub font_size_px: u16,
    /// Logical card corner radius in pixels (`0..=64`).
    pub corner_radius_px: u16,
    /// Optional card backdrop blur radius (`0..=40`).
    pub blur_radius_px: u16,
    /// Optional relative wallpaper image filename confined to the theme directory.
    pub background_image: Option<String>,
    /// Theme color palette.
    pub palette: Palette,
}

impl Default for ThemeManifest {
    fn default() -> Self {
        Self::elysian_default()
    }
}

impl ThemeManifest {
    /// Return the built-in Elysian Realm / Miss Pink Elf theme.
    #[must_use]
    pub fn elysian_default() -> Self {
        Self {
            name: "Elysian Realm".to_string(),
            font_family: "sans-serif".to_string(),
            font_size_px: 16,
            corner_radius_px: 18,
            blur_radius_px: 16,
            background_image: None,
            palette: Palette::elysian_realm(),
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn strip_optional_quotes(raw: &str) -> Result<&str, ThemeError> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        let val = inner
            .strip_suffix('"')
            .ok_or(ThemeError::InvalidManifest("unterminated quoted string"))?;
        if val.contains('"') || val.contains('\\') {
            return Err(ThemeError::InvalidManifest(
                "quotes or backslashes disallowed in theme string",
            ));
        }
        Ok(val)
    } else {
        Ok(trimmed)
    }
}

/// Validate a relative wallpaper asset path inside a theme directory.
pub fn validate_relative_asset(raw: &str) -> Result<(), ThemeError> {
    if raw.is_empty() || raw.len() > 128 || has_control_chars(raw) || raw.contains('\\') {
        return Err(ThemeError::UnsafePath("invalid asset path characters"));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(ThemeError::UnsafePath("asset path must be relative"));
    }
    let mut saw_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            _ => return Err(ThemeError::UnsafePath("traversal disallowed in asset path")),
        }
    }
    if !saw_normal {
        return Err(ThemeError::UnsafePath("empty asset path"));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .ok_or(ThemeError::UnsafePath("asset missing extension"))?;
    if !ALLOWED_IMAGE_EXTS.contains(&ext.as_str()) {
        return Err(ThemeError::UnsafePath("disallowed asset extension"));
    }
    Ok(())
}

/// Parse a sandboxed `key = value` theme manifest string.
pub fn parse_theme_manifest(input: &str) -> Result<ThemeManifest, ThemeError> {
    if input.len() > MAX_THEME_BYTES {
        return Err(ThemeError::TooLarge);
    }
    let mut theme = ThemeManifest::elysian_default();
    let mut section = String::new();

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(after_open) = line.strip_prefix('[') {
            let name = after_open
                .strip_suffix(']')
                .ok_or(ThemeError::InvalidManifest("unterminated section header"))?
                .trim()
                .to_ascii_lowercase();
            if !matches!(name.as_str(), "theme" | "palette" | "layout") {
                return Err(ThemeError::InvalidManifest("unknown theme section"));
            }
            section = name;
            continue;
        }
        let (raw_key, raw_val) = line
            .split_once('=')
            .ok_or(ThemeError::InvalidManifest("expected key = value"))?;
        let key = raw_key.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "exec" | "command" | "script" | "qml" | "url" | "import" | "plugin"
        ) {
            return Err(ThemeError::ForbiddenDirective(
                "executable or script directives are prohibited",
            ));
        }
        let val = strip_optional_quotes(raw_val)?;
        if has_control_chars(val) {
            return Err(ThemeError::InvalidManifest("control character in value"));
        }

        match (section.as_str(), key.as_str()) {
            ("", "name") | ("theme", "name") => {
                if val.is_empty() || val.len() > MAX_THEME_TEXT_BYTES {
                    return Err(ThemeError::InvalidManifest("invalid theme name length"));
                }
                theme.name = val.to_string();
            }
            ("", "font_family") | ("theme", "font_family") => {
                if val.is_empty() || val.len() > MAX_THEME_TEXT_BYTES {
                    return Err(ThemeError::InvalidManifest("invalid font_family length"));
                }
                theme.font_family = val.to_string();
            }
            ("", "background_image") | ("theme", "background_image") => {
                if val.is_empty() {
                    theme.background_image = None;
                } else {
                    validate_relative_asset(val)?;
                    theme.background_image = Some(val.to_string());
                }
            }
            ("", "font_size_px") | ("layout", "font_size_px") => {
                let sz: u16 = val
                    .parse()
                    .map_err(|_| ThemeError::InvalidManifest("invalid font_size_px"))?;
                if !(8..=72).contains(&sz) {
                    return Err(ThemeError::InvalidManifest("font_size_px out of range"));
                }
                theme.font_size_px = sz;
            }
            ("", "corner_radius_px") | ("layout", "corner_radius_px") => {
                let r: u16 = val
                    .parse()
                    .map_err(|_| ThemeError::InvalidManifest("invalid corner_radius_px"))?;
                if r > 64 {
                    return Err(ThemeError::InvalidManifest("corner_radius_px out of range"));
                }
                theme.corner_radius_px = r;
            }
            ("", "blur_radius_px") | ("layout", "blur_radius_px") => {
                let r: u16 = val
                    .parse()
                    .map_err(|_| ThemeError::InvalidManifest("invalid blur_radius_px"))?;
                if r > 40 {
                    return Err(ThemeError::InvalidManifest("blur_radius_px out of range"));
                }
                theme.blur_radius_px = r;
            }
            ("palette", color_key) | ("", color_key) => {
                let color = RgbaColor::parse_hex(val)
                    .ok_or(ThemeError::InvalidManifest("invalid hex color"))?;
                match color_key {
                    "background" => theme.palette.background = color,
                    "surface" => theme.palette.surface = color,
                    "input_bg" => theme.palette.input_bg = color,
                    "accent" => theme.palette.accent = color,
                    "text" => theme.palette.text = color,
                    "text_muted" => theme.palette.text_muted = color,
                    "error" => theme.palette.error = color,
                    "success" => theme.palette.success = color,
                    "focus_ring" => theme.palette.focus_ring = color,
                    _ => return Err(ThemeError::InvalidManifest("unknown theme key")),
                }
            }
            _ => return Err(ThemeError::InvalidManifest("unknown theme key")),
        }
    }
    Ok(theme)
}

/// Load and validate `theme.toml` (and any referenced relative image asset)
/// from `theme_dir`, rejecting symlinks and escapes outside `theme_dir`.
pub fn load_theme_dir(theme_dir: &Path) -> Result<ThemeManifest, ThemeError> {
    let dir_meta = fs::symlink_metadata(theme_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(ThemeError::UnsafePath("theme dir must be a real directory"));
    }
    let manifest_path = theme_dir.join(THEME_MANIFEST_FILE);
    let meta = fs::symlink_metadata(&manifest_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ThemeError::UnsafePath(
            "theme manifest must be a regular file",
        ));
    }
    if meta.len() > MAX_THEME_BYTES as u64 {
        return Err(ThemeError::TooLarge);
    }
    let raw = fs::read_to_string(&manifest_path)?;
    let theme = parse_theme_manifest(&raw)?;
    if let Some(ref asset) = theme.background_image {
        let asset_path = theme_dir.join(asset);
        let asset_meta = fs::symlink_metadata(&asset_path)?;
        if asset_meta.file_type().is_symlink() || !asset_meta.is_file() {
            return Err(ThemeError::UnsafePath("theme asset must be a regular file"));
        }
        let root_canon = fs::canonicalize(theme_dir)?;
        let asset_canon = fs::canonicalize(&asset_path)?;
        if !asset_canon.starts_with(&root_canon) {
            return Err(ThemeError::UnsafePath(
                "theme asset escapes theme directory",
            ));
        }
    }
    Ok(theme)
}
