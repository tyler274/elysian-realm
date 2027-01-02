//! Clean-room pure-safe XDG Desktop Portal daemon (`DAB-3677`, Milestone M68.3).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod consent;
pub mod file_chooser;
pub mod inhibit;
pub mod ipc;
pub mod notifications;
pub mod open_uri;
pub mod screencast;
pub mod settings;

#[cfg(kani)]
mod kani_proofs;

use std::fmt;
use std::path::PathBuf;

/// Canonical freedesktop D-Bus name for the XDG Desktop Portal umbrella interface.
pub const PORTAL_DESKTOP_BUS_NAME: &str = "org.freedesktop.portal.Desktop";

/// Maximum byte length of one portal IPC request line.
pub const MAX_PORTAL_REQUEST_BYTES: usize = 16384;
/// Maximum persisted session/one-shot consent grants.
pub const MAX_PORTAL_CONSENTS: usize = 256;
/// Maximum active notifications held simultaneously.
pub const MAX_NOTIFICATIONS: usize = 128;
/// Maximum active suspend/idle/logout inhibitors.
pub const MAX_INHIBITORS: usize = 64;

/// Errors returned by XDG Desktop Portal backends and IPC handlers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortalError {
    /// Interface is intentionally disabled and fails closed.
    DeniedFailClosed(&'static str),
    /// Explicit user consent is required before granting access.
    ConsentRequired(&'static str),
    /// Malformed or out-of-bounds caller input.
    InvalidInput(String),
    /// Filesystem path escaped allowed roots or traversed a symlink.
    PathRejected(String),
    /// URI scheme or syntax was rejected by policy.
    SchemeRejected(String),
    /// Bounded portal table capacity was reached.
    CapacityExceeded(&'static str),
    /// Requested session, notification, or inhibitor handle does not exist.
    NotFound(String),
    /// Underlying socket or filesystem I/O error.
    Io(String),
}

impl fmt::Display for PortalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeniedFailClosed(iface) => write!(f, "portal denied (fail-closed): {iface}"),
            Self::ConsentRequired(what) => write!(f, "explicit user consent required: {what}"),
            Self::InvalidInput(msg) => write!(f, "invalid portal input: {msg}"),
            Self::PathRejected(p) => write!(f, "portal path rejected: {p}"),
            Self::SchemeRejected(u) => write!(f, "portal URI rejected: {u}"),
            Self::CapacityExceeded(what) => write!(f, "portal capacity exceeded: {what}"),
            Self::NotFound(id) => write!(f, "portal resource not found: {id}"),
            Self::Io(msg) => write!(f, "portal I/O error: {msg}"),
        }
    }
}

impl std::error::Error for PortalError {}

/// Supported and explicitly fail-closed XDG Desktop Portal interfaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortalBackend {
    /// `org.freedesktop.portal.FileChooser`.
    FileChooser,
    /// `org.freedesktop.portal.ScreenCast`.
    ScreenCast,
    /// `org.freedesktop.portal.OpenURI`.
    OpenUri,
    /// `org.freedesktop.portal.Notification`.
    Notification,
    /// `org.freedesktop.portal.Settings`.
    Settings,
    /// `org.freedesktop.portal.Inhibit`.
    Inhibit,
    /// `org.freedesktop.portal.Secret` (fail-closed).
    Secret,
    /// `org.freedesktop.portal.Account` (fail-closed).
    Account,
    /// `org.freedesktop.portal.GlobalShortcuts` (fail-closed).
    GlobalShortcuts,
}

impl PortalBackend {
    /// Return `true` only for interfaces implemented by this daemon.
    #[must_use]
    pub const fn is_enabled_default(self) -> bool {
        matches!(
            self,
            Self::FileChooser
                | Self::ScreenCast
                | Self::OpenUri
                | Self::Notification
                | Self::Settings
                | Self::Inhibit
        )
    }

    /// Canonical freedesktop portal interface name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileChooser => "org.freedesktop.portal.FileChooser",
            Self::ScreenCast => "org.freedesktop.portal.ScreenCast",
            Self::OpenUri => "org.freedesktop.portal.OpenURI",
            Self::Notification => "org.freedesktop.portal.Notification",
            Self::Settings => "org.freedesktop.portal.Settings",
            Self::Inhibit => "org.freedesktop.portal.Inhibit",
            Self::Secret => "org.freedesktop.portal.Secret",
            Self::Account => "org.freedesktop.portal.Account",
            Self::GlobalShortcuts => "org.freedesktop.portal.GlobalShortcuts",
        }
    }
}

/// Aggregated state for all XDG Desktop Portal backends.
#[derive(Debug)]
pub struct PortalBroker {
    /// Explicit consent store shared by gated portals.
    pub consent: consent::ConsentStore,
    /// Allowed-root confined file chooser backend.
    pub file_chooser: file_chooser::FileChooserBackend,
    /// Consent-gated screencast DMA-BUF token broker.
    pub screencast: screencast::ScreenCastBackend,
    /// Allowlisted URI opener backend.
    pub open_uri: open_uri::OpenUriBackend,
    /// Bounded sanitized notification backend.
    pub notifications: notifications::NotificationBackend,
    /// Read-only allowlisted desktop settings backend.
    pub settings: settings::SettingsBackend,
    /// Bounded inhibitor backend with optional logind forwarding.
    pub inhibit: inhibit::InhibitBackend,
}

impl PortalBroker {
    /// Construct a portal broker with configured file-chooser roots and optional logind socket.
    #[must_use]
    pub fn new(allowed_roots: Vec<PathBuf>, logind_socket: Option<PathBuf>) -> Self {
        Self {
            consent: consent::ConsentStore::new(),
            file_chooser: file_chooser::FileChooserBackend::new(allowed_roots),
            screencast: screencast::ScreenCastBackend::new(),
            open_uri: open_uri::OpenUriBackend::new(),
            notifications: notifications::NotificationBackend::new(),
            settings: settings::SettingsBackend::default(),
            inhibit: inhibit::InhibitBackend::new(logind_socket),
        }
    }

    /// Reject disabled high-privilege portal interfaces explicitly.
    pub fn check_fail_closed(backend: PortalBackend) -> Result<(), PortalError> {
        if !backend.is_enabled_default() {
            return Err(PortalError::DeniedFailClosed(backend.as_str()));
        }
        Ok(())
    }
}
