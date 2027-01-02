//! Clean-room atomic DRM/KMS commit planner, plane allocator, direct-scanout solver, VRR pacer, and EDID/HDR10 metadata layout (`DAB-3667`, Milestone M66.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum active CRTC display pipelines supported in one atomic commit.
pub const MAX_KMS_CRTC: usize = 8;
/// Maximum primary, cursor, and overlay planes tracked per commit.
pub const MAX_KMS_PLANES: usize = 32;
/// Maximum parsed EDID descriptor block size in bytes.
pub const MAX_EDID_BYTES: usize = 512;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_KMS_CRTC > 0);
        assert!(MAX_KMS_PLANES > 0);
        assert!(MAX_EDID_BYTES > 0);
    }
}
