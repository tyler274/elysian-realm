//! Pure-safe NSS enumeration cursor and recursion-block state (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::sync::{Mutex, OnceLock};

/// Tracks enumeration cursors for `setpwent`/`getpwent_r` and `setgrent`/`getgrent_r`.
#[derive(Debug, Default)]
pub struct NssEnumState {
    /// Current `passwd` enumeration cursor index.
    pub pw_cursor: usize,
    /// Current `group` enumeration cursor index.
    pub gr_cursor: usize,
}

static ENUM_STATE: OnceLock<Mutex<NssEnumState>> = OnceLock::new();

/// Returns the process-global NSS enumeration state.
pub fn enum_state() -> &'static Mutex<NssEnumState> {
    ENUM_STATE.get_or_init(|| Mutex::new(NssEnumState::default()))
}

thread_local! {
    static NSS_BLOCKED: Cell<bool> = const { Cell::new(false) };
}

/// Sets the per-thread recursion guard (`_nss_systemd_block`).
pub fn set_blocked(blocked: bool) {
    NSS_BLOCKED.with(|flag| flag.set(blocked));
}

/// Reads the per-thread recursion guard (`_nss_systemd_is_blocked`).
#[must_use]
pub fn is_blocked() -> bool {
    NSS_BLOCKED.with(Cell::get)
}

/// Validates `_nss_systemd_initgroups_dyn` cursor/capacity bounds and computes
/// the effective write ceiling (`limit` caps when positive and smaller than `size`).
#[must_use]
pub const fn initgroups_write_cap(start: isize, size: isize, limit: isize) -> Option<isize> {
    if start < 0 || size < start {
        return None;
    }
    if limit > 0 && limit < size {
        Some(limit)
    } else {
        Some(size)
    }
}
