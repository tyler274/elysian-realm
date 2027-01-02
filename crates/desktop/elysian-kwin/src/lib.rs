//! Clean-room KWin-parity Wayland workspace manager, window rules, tiling, XWayland bridge, and CLI control plane (`DAB-3669`, Milestone M66.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum managed windows tracked in a workspace snapshot.
pub const MAX_WORKSPACE_WINDOWS: usize = 256;
/// Maximum configured virtual desktops per workspace.
pub const MAX_VIRTUAL_DESKTOPS: usize = 16;
/// Maximum declarative window rules evaluated per window.
pub const MAX_WINDOW_RULES: usize = 128;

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
