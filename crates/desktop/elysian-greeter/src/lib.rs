//! Clean-room zero-Qt/QML greeter UI engine, theme manifest parser, credential
//! buffer, and `elysian-dm` IPC client (`DAB-3664`, Milestone M65.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(kani)]
mod kani_proofs;

pub mod ipc;
pub mod render;
pub mod secret;
pub mod state;
pub mod theme;

/// Maximum credential buffer capacity in bytes.
pub const MAX_PASSWORD_BYTES: usize = 256;
/// Maximum draw-list commands emitted per greeter frame.
pub const MAX_DRAW_COMMANDS: usize = 4096;
/// Maximum theme manifest file size in bytes.
pub const MAX_THEME_BYTES: usize = 65536;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_PASSWORD_BYTES > 0);
        assert!(MAX_DRAW_COMMANDS > 0);
        assert!(MAX_THEME_BYTES > 0);
    }
}
