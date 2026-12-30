//! `VK_KHR_buffer_device_address` bounds and Vulkan 1.3 capability gating checks.

/// Maximum supported cooperative-matrix tile edge length.
pub const MAX_COOP_TILE_DIM: u32 = 64;

/// Overflow-safe bounds check verifying `[ptr, ptr + access_bytes)` falls
/// completely within non-zero `[base_va, base_va + size_bytes)`.
#[inline]
#[must_use]
pub const fn is_bda_range_safe(base_va: u64, size_bytes: u64, ptr: u64, access_bytes: u64) -> bool {
    if base_va == 0 || size_bytes == 0 || ptr == 0 || access_bytes == 0 {
        return false;
    }
    let Some(end) = base_va.checked_add(size_bytes) else {
        return false;
    };
    let Some(access_end) = ptr.checked_add(access_bytes) else {
        return false;
    };
    ptr >= base_va && access_end <= end
}

/// Fail-closed check ensuring BDA lowering is never enabled without Vulkan 1.3.
#[inline]
#[must_use]
pub const fn is_compile_caps_safe(
    vulkan_1_3: bool,
    requested_bda: bool,
    effective_bda: bool,
) -> bool {
    if effective_bda {
        vulkan_1_3 && requested_bda
    } else {
        true
    }
}

/// Validates cooperative-matrix stride bounds against layout and tile size.
#[inline]
#[must_use]
pub const fn is_coop_mat_stride_safe(rows: u32, cols: u32, stride: u32, col_major: bool) -> bool {
    if rows == 0 || cols == 0 || rows > MAX_COOP_TILE_DIM || cols > MAX_COOP_TILE_DIM {
        return false;
    }
    let min_stride = if col_major { rows } else { cols };
    stride >= min_stride
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bda_caps_and_stride_checks() {
        assert!(is_bda_range_safe(0x1000, 0x200, 0x1000, 0x200));
        assert!(!is_bda_range_safe(0, 0x200, 0, 0x10));
        assert!(!is_bda_range_safe(0x1000, 0x200, 0x11f0, 0x20));
        assert!(!is_bda_range_safe(u64::MAX - 8, 16, u64::MAX - 8, 4));
        assert!(!is_bda_range_safe(0x1000, 0x200, u64::MAX - 2, 8));

        assert!(is_compile_caps_safe(true, true, true));
        assert!(!is_compile_caps_safe(false, true, true));
        assert!(!is_compile_caps_safe(true, false, true));
        assert!(is_compile_caps_safe(false, false, false));

        assert!(is_coop_mat_stride_safe(16, 16, 16, false));
        assert!(!is_coop_mat_stride_safe(16, 16, 15, false));
        assert!(!is_coop_mat_stride_safe(0, 16, 16, true));
        assert!(!is_coop_mat_stride_safe(65, 16, 65, true));
    }
}
