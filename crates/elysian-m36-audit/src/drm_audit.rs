// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DRM atomic modesetting, VRR/HDR metadata, and `DRM_SYNCOBJ_TIMELINE` checks.

/// Maximum planes validated in a single atomic commit.
pub const MAX_ATOMIC_PLANES: u32 = 32;
/// Maximum timeline point accepted without approaching `u64::MAX` wrap.
pub const MAX_SYNCOBJ_POINT: u64 = 18_446_744_073_709_551_614;

/// Validates multi-CRTC/plane bounds and HDR/VRR gating on an atomic commit.
#[inline]
#[must_use]
pub const fn is_atomic_commit_safe(
    crtc_count: u32,
    plane_count: u32,
    plane_in_fb_bounds: bool,
    hdr_meta_valid: bool,
    vrr_ok: bool,
) -> bool {
    crtc_count > 0
        && plane_count <= MAX_ATOMIC_PLANES
        && plane_in_fb_bounds
        && hdr_meta_valid
        && vrr_ok
}

/// Validates VRR minimum/maximum refresh bounds (`0 < min_hz <= max_hz <= 480`).
#[inline]
#[must_use]
pub const fn is_vrr_range_safe(vrr_enabled: bool, min_hz: u16, max_hz: u16) -> bool {
    if !vrr_enabled {
        return true;
    }
    min_hz > 0 && min_hz <= max_hz && max_hz <= 480
}

/// Enforces strictly monotonic timeline progression (`next_point >= cur_point`)
/// with explicit ceiling below `u64::MAX`.
#[inline]
#[must_use]
pub const fn is_syncobj_timeline_monotonic(cur_point: u64, next_point: u64) -> bool {
    cur_point <= MAX_SYNCOBJ_POINT && next_point <= MAX_SYNCOBJ_POINT && next_point >= cur_point
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drm_atomic_and_syncobj_invariants() {
        assert!(is_atomic_commit_safe(1, 8, true, true, true));
        assert!(!is_atomic_commit_safe(0, 8, true, true, true));
        assert!(!is_atomic_commit_safe(1, 33, true, true, true));
        assert!(is_vrr_range_safe(true, 48, 240));
        assert!(!is_vrr_range_safe(true, 144, 60));
        assert!(is_vrr_range_safe(false, 0, 0));
        assert!(is_syncobj_timeline_monotonic(10, 11));
        assert!(!is_syncobj_timeline_monotonic(11, 10));
        assert!(!is_syncobj_timeline_monotonic(u64::MAX, u64::MAX));
    }
}
