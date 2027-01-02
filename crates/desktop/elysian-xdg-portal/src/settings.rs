//! Read-only allowlisted `org.freedesktop.portal.Settings` backend.

use crate::PortalError;

/// Canonical color-scheme values returned by `org.freedesktop.appearance`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColorScheme {
    /// No preference (`0`).
    NoPreference,
    /// Prefer dark (`1`).
    PreferDark,
    /// Prefer light (`2`).
    PreferLight,
}

impl ColorScheme {
    /// Numeric XDG Settings protocol value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NoPreference => 0,
            Self::PreferDark => 1,
            Self::PreferLight => 2,
        }
    }
}

/// Read-only desktop appearance and accessibility settings snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingsBackend {
    /// Preferred color scheme.
    pub color_scheme: ColorScheme,
    /// High-contrast preference (`0` = normal, `1` = high).
    pub contrast: u32,
    /// Hex RGB accent color string.
    pub accent_color: String,
    /// Font scaling factor in percent (`100..=300`).
    pub font_scale_percent: u32,
    /// Reduced-motion accessibility flag.
    pub reduced_motion: bool,
}

impl Default for SettingsBackend {
    fn default() -> Self {
        Self {
            color_scheme: ColorScheme::PreferDark,
            contrast: 0,
            accent_color: "#f48fb1".to_string(),
            font_scale_percent: 100,
            reduced_motion: false,
        }
    }
}

impl SettingsBackend {
    /// Read one allowlisted `(namespace, key)` setting as a string value.
    pub fn read(&self, namespace: &str, key: &str) -> Result<String, PortalError> {
        match (namespace, key) {
            ("org.freedesktop.appearance", "color-scheme") => {
                Ok(self.color_scheme.as_u32().to_string())
            }
            ("org.freedesktop.appearance", "contrast") => Ok(self.contrast.to_string()),
            ("org.freedesktop.appearance", "accent-color") => Ok(self.accent_color.clone()),
            ("org.freedesktop.appearance", "reduced-motion") => {
                Ok(if self.reduced_motion { "1" } else { "0" }.to_string())
            }
            ("org.elysian.desktop", "font-scale") => Ok(self.font_scale_percent.to_string()),
            ("org.elysian.desktop", "reduced-motion") => Ok(self.reduced_motion.to_string()),
            _ => Err(PortalError::DeniedFailClosed(
                "disallowed settings namespace or key",
            )),
        }
    }
}
