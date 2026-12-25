//! Wayland/DMABUF frame-pacing and Chrome DevTools Protocol (CDP)
//! input-isolation checks (`DAB-268`, `DAB-253`, `DAB-1213`).

/// Maximum permitted Wayland/DMABUF frame width in pixels.
pub const MAX_FRAME_WIDTH: u32 = 16_384;

/// Maximum permitted Wayland/DMABUF frame height in pixels.
pub const MAX_FRAME_HEIGHT: u32 = 16_384;

/// Maximum permitted row stride in bytes (64 KiB).
pub const MAX_FRAME_STRIDE_BYTES: u64 = 65_536;

/// Maximum permitted single DMABUF frame allocation (256 MiB).
pub const MAX_DMABUF_SIZE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum permitted target refresh rate (Hz).
pub const MAX_TARGET_FPS: u32 = 480;

/// All-ones hot-unplug / bus-fault fence handle sentinel.
pub const MMIO_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Descriptor for one Wayland DMABUF presented frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmabufFrameDescriptor {
    /// Frame width in pixels (`1..=MAX_FRAME_WIDTH`).
    pub width: u32,
    /// Frame height in pixels (`1..=MAX_FRAME_HEIGHT`).
    pub height: u32,
    /// Bytes per pixel (`4` for RGBA8/XRGB8, `8` for FP16).
    pub bytes_per_pixel: u8,
    /// Row stride in bytes.
    pub stride_bytes: u64,
    /// Total backing DMABUF size in bytes.
    pub total_bytes: u64,
    /// Explicit syncobj/dma_fence handle (must not be `0` or [`MMIO_POISON_64`]).
    pub fence_handle: u64,
    /// Target presentation refresh rate (`1..=MAX_TARGET_FPS`).
    pub target_fps: u32,
    /// Observed inter-frame delta in microseconds (`> 0`).
    pub frame_delta_us: u64,
}

/// Security policy for an active Chrome DevTools Protocol (CDP) control session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CdpSessionPolicy {
    /// Endpoint bound strictly to loopback (`127.0.0.1` / `[::1]`).
    pub loopback_only: bool,
    /// Non-empty ephemeral authentication token required on session attach.
    pub auth_token_present: bool,
    /// Wildcard CORS/origin (`*`) enabled (forbidden).
    pub wildcard_origin_allowed: bool,
    /// Explicit human-in-the-loop (HITL) approval active for synthetic input.
    pub hitl_input_granted: bool,
    /// Caller requests synthetic mouse/keyboard injection.
    pub input_injection_requested: bool,
    /// Target frame origin matches pinned session allowlist.
    pub frame_origin_verified: bool,
}

/// Fail-closed validation error returned by [`validate_dmabuf_frame`] and
/// [`validate_cdp_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaylandCdpError {
    /// Frame dimensions or pixel format are invalid.
    InvalidFrameDimensions,
    /// Row stride is smaller than `width * bytes_per_pixel` or exceeds maximum.
    StrideTooSmall,
    /// Backing DMABUF size overflows or does not cover `stride * height`.
    BufferOverflow,
    /// Explicit sync fence handle is zero or all-ones poison.
    FencePoison,
    /// Frame refresh rate or inter-frame delta is invalid.
    InvalidFramePacing,
    /// CDP endpoint is non-loopback or missing authentication token.
    CdpRemoteBindForbidden,
    /// CDP wildcard origin is forbidden.
    CdpOriginWildcardForbidden,
    /// CDP synthetic input injection blocked without HITL and origin verification.
    CdpInputInjectionBlocked,
}

/// Validates Wayland DMABUF geometry, explicit fence poison, and frame pacing.
pub const fn validate_dmabuf_frame(desc: DmabufFrameDescriptor) -> Result<(), WaylandCdpError> {
    if desc.fence_handle == 0 || desc.fence_handle == MMIO_POISON_64 {
        return Err(WaylandCdpError::FencePoison);
    }
    if desc.width == 0
        || desc.width > MAX_FRAME_WIDTH
        || desc.height == 0
        || desc.height > MAX_FRAME_HEIGHT
        || (desc.bytes_per_pixel != 4 && desc.bytes_per_pixel != 8)
    {
        return Err(WaylandCdpError::InvalidFrameDimensions);
    }
    let min_stride = (desc.width as u64) * (desc.bytes_per_pixel as u64);
    if desc.stride_bytes < min_stride || desc.stride_bytes > MAX_FRAME_STRIDE_BYTES {
        return Err(WaylandCdpError::StrideTooSmall);
    }
    let min_bytes = match desc.stride_bytes.checked_mul(desc.height as u64) {
        Some(v) => v,
        None => return Err(WaylandCdpError::BufferOverflow),
    };
    if min_bytes > MAX_DMABUF_SIZE_BYTES
        || desc.total_bytes < min_bytes
        || desc.total_bytes > MAX_DMABUF_SIZE_BYTES
    {
        return Err(WaylandCdpError::BufferOverflow);
    }
    if desc.target_fps == 0 || desc.target_fps > MAX_TARGET_FPS || desc.frame_delta_us == 0 {
        return Err(WaylandCdpError::InvalidFramePacing);
    }
    Ok(())
}

/// Validates Chrome DevTools Protocol (CDP) session binding and input isolation.
pub const fn validate_cdp_session(policy: CdpSessionPolicy) -> Result<(), WaylandCdpError> {
    if !policy.loopback_only || !policy.auth_token_present {
        return Err(WaylandCdpError::CdpRemoteBindForbidden);
    }
    if policy.wildcard_origin_allowed {
        return Err(WaylandCdpError::CdpOriginWildcardForbidden);
    }
    if policy.input_injection_requested
        && (!policy.hitl_input_granted || !policy.frame_origin_verified)
    {
        return Err(WaylandCdpError::CdpInputInjectionBlocked);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn dmabuf_and_cdp_checks_fail_closed() {
        let frame = DmabufFrameDescriptor {
            width: 1920,
            height: 1080,
            bytes_per_pixel: 4,
            stride_bytes: 1920 * 4,
            total_bytes: 1920 * 4 * 1080,
            fence_handle: 7,
            target_fps: 120,
            frame_delta_us: 8_333,
        };
        assert_eq!(validate_dmabuf_frame(frame), Ok(()));

        let poisoned = DmabufFrameDescriptor {
            fence_handle: MMIO_POISON_64,
            ..frame
        };
        assert_eq!(
            validate_dmabuf_frame(poisoned),
            Err(WaylandCdpError::FencePoison)
        );

        let short_buf = DmabufFrameDescriptor {
            total_bytes: 1024,
            ..frame
        };
        assert_eq!(
            validate_dmabuf_frame(short_buf),
            Err(WaylandCdpError::BufferOverflow)
        );

        let cdp = CdpSessionPolicy {
            loopback_only: true,
            auth_token_present: true,
            wildcard_origin_allowed: false,
            hitl_input_granted: false,
            input_injection_requested: true,
            frame_origin_verified: true,
        };
        assert_eq!(
            validate_cdp_session(cdp),
            Err(WaylandCdpError::CdpInputInjectionBlocked)
        );
        let cdp_ok = CdpSessionPolicy {
            hitl_input_granted: true,
            ..cdp
        };
        assert_eq!(validate_cdp_session(cdp_ok), Ok(()));
    }
}
