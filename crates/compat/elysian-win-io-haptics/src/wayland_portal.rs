// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wayland relative pointer lock preconditions and XDG Portal file-picker
//! validation for Windows/GDK applications running on Elysia.

use crate::IoHapticsError;

/// Maximum title length accepted for an XDG Portal file picker dialog.
pub const WAYLAND_MAX_TITLE_BYTES: usize = 128;
/// Maximum number of MIME/extension filter entries in one portal dialog.
pub const PORTAL_MAX_FILTERS: usize = 16;
/// Maximum byte length of a single filter label or glob pattern.
pub const PORTAL_MAX_FILTER_BYTES: usize = 64;

/// Request parameters for acquiring a Wayland relative pointer lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerLockRequest {
    /// Non-zero compositor surface identifier.
    pub surface_id: u32,
    /// True when the compositor advertises `zwp_relative_pointer_manager_v1`.
    pub relative_supported: bool,
    /// True when `surface_id` currently owns keyboard/pointer focus.
    pub focused: bool,
}

/// Request parameters for invoking an XDG Portal file picker dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalPickerRequest {
    /// True when triggered by an explicit recent user gesture.
    pub user_gesture: bool,
    /// UTF-8 byte length of the dialog title.
    pub title_len: usize,
    /// Number of requested file filters.
    pub filter_count: usize,
    /// Maximum UTF-8 byte length across all filter entries.
    pub max_filter_len: usize,
    /// True when any label or path contained traversal or shell metacharacters.
    pub has_traversal_or_shell_meta: bool,
}

/// Validate Wayland relative pointer lock preconditions.
pub const fn validate_pointer_lock(req: PointerLockRequest) -> Result<(), IoHapticsError> {
    if req.surface_id == 0 || !req.relative_supported || !req.focused {
        Err(IoHapticsError::PointerLockDenied)
    } else {
        Ok(())
    }
}

/// Validate XDG Portal file-picker request bounds and user-gesture requirement.
pub const fn validate_portal_picker(req: PortalPickerRequest) -> Result<(), IoHapticsError> {
    if !req.user_gesture
        || req.title_len > WAYLAND_MAX_TITLE_BYTES
        || req.filter_count > PORTAL_MAX_FILTERS
        || req.max_filter_len > PORTAL_MAX_FILTER_BYTES
        || req.has_traversal_or_shell_meta
    {
        Err(IoHapticsError::PortalRequestDenied)
    } else {
        Ok(())
    }
}

/// Verify that a portal filter label or filename hint contains no disallowed characters.
#[must_use]
pub fn is_portal_label_safe(label: &str) -> bool {
    if label.is_empty() || label.len() > PORTAL_MAX_FILTER_BYTES || label.contains("..") {
        return false;
    }
    !label.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b'/' | b'\\' | b';' | b'|' | b'&' | b'$' | b'`' | b'<' | b'>'
            )
    })
}
