//! Clean-room zero-C-dep Wayland wire protocol codec, bounded object registry,
//! XKB keymap, and pointer state machine (`DAB-3666`, Milestone M66.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod input;
pub mod latch;
pub mod registry;
pub mod wire;
pub mod xkb;

#[cfg(kani)]
mod kani_proofs;

/// Fixed byte width of a Wayland wire message header.
pub const WL_HEADER_BYTES: usize = 8;
/// Maximum permitted Wayland message payload size in bytes.
pub const MAX_WL_MSG_BYTES: usize = 65536;
/// Maximum SCM_RIGHTS file descriptors attached per Wayland message.
pub const MAX_WL_FDS_PER_MSG: usize = 16;
/// Maximum live objects tracked in a bounded Wayland registry.
pub const MAX_WL_OBJECTS: usize = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(WL_HEADER_BYTES > 0);
        assert!(MAX_WL_MSG_BYTES > 0);
        assert!(MAX_WL_FDS_PER_MSG > 0);
        assert!(MAX_WL_OBJECTS > 0);
    }
}
