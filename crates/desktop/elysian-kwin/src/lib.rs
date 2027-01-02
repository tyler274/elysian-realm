//! Clean-room KWin-parity Wayland workspace manager, window rules, tiling,
//! XWayland bridge, and CLI control plane (`DAB-3669`, Milestone M66.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod effects;
pub mod geometry;
pub mod ipc;
pub mod rules;
pub mod workspace;
pub mod xwayland;

#[cfg(kani)]
mod kani_proofs;

/// Maximum managed windows tracked in a workspace snapshot.
pub const MAX_WORKSPACE_WINDOWS: usize = 256;
/// Maximum configured virtual desktops per workspace.
pub const MAX_VIRTUAL_DESKTOPS: usize = 16;
/// Maximum declarative window rules evaluated per window.
pub const MAX_WINDOW_RULES: usize = 128;

/// Errors returned by `elysian-kwin` configuration, workspace, rule, or IPC operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KwinError {
    /// A configured bound or resource limit was exceeded.
    LimitExceeded(&'static str),
    /// Invalid configuration or CLI parameter.
    InvalidConfig(&'static str),
    /// Invalid rectangle or output geometry.
    InvalidGeometry(&'static str),
    /// Invalid declarative window rule syntax or value.
    InvalidRule(&'static str),
    /// Invalid or forbidden filesystem/socket path.
    InvalidPath(&'static str),
    /// Unknown or malformed IPC command.
    InvalidCommand(&'static str),
    /// Operation invalid in the current state-machine state.
    InvalidState(&'static str),
    /// Requested window, desktop, or activity was not found.
    NotFound(&'static str),
    /// Underlying operating-system I/O error message.
    Io(String),
}

impl core::fmt::Display for KwinError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            Self::InvalidGeometry(msg) => write!(f, "invalid geometry: {msg}"),
            Self::InvalidRule(msg) => write!(f, "invalid rule: {msg}"),
            Self::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            Self::InvalidCommand(msg) => write!(f, "invalid command: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for KwinError {}

pub use effects::{
    ActiveEffect, AltTabState, EFFECT_PROGRESS_MAX, EffectKind, EffectScheduler,
    MAX_ACTIVE_EFFECTS, compute_progress_permille, smoothstep_permille,
};
pub use geometry::{
    MAX_SNAP_DISTANCE, OutputInfo, Point, QuickTileZone, Rect, Size, SnapEdges,
    apply_magnetic_snap, clamp_to_bounds, compute_quick_tile,
};
pub use ipc::{
    ControlCommand, MAX_IPC_LINE_BYTES, MAX_IPC_REPLY_BYTES, MAX_UNIX_SOCKET_PATH_BYTES,
    execute_command, execute_command_with_rules_dir, validate_socket_path,
};
#[cfg(unix)]
pub use ipc::{SocketGuard, bind_hardened_unix_socket, read_bounded_line, send_control_command};
pub use rules::{
    MAX_GLOB_STEPS, MAX_JSON_DEPTH, MAX_RULE_FILE_BYTES, MAX_RULE_PATTERN_BYTES, MatchOp,
    RuleAction, RuleMatch, RuleSet, WINDOW_RULES_JSON_SCHEMA, WindowRule, glob_match_bounded,
    load_rules_file, load_rules_file_confined,
};
pub use workspace::{
    Activity, ActivityId, DEFAULT_SNAP_DISTANCE, DesktopId, DirectScanoutStatus, FocusPolicy,
    MAX_ACTIVITIES, MAX_WINDOW_TEXT_BYTES, StackLayer, VirtualDesktop, Window, WindowId,
    WindowState, Workspace, WorkspaceStats,
};
pub use xwayland::{
    MAX_X11_DISPLAY, MAX_XWAYLAND_RESTARTS, MAX_XWAYLAND_WINDOWS, XWaylandBridge, XWaylandState,
    XWaylandWindow,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_WORKSPACE_WINDOWS > 0);
        assert!(MAX_VIRTUAL_DESKTOPS > 0);
        assert!(MAX_WINDOW_RULES > 0);
    }
}
