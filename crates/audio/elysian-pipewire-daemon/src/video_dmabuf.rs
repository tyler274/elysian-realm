//! DMA-BUF video negotiation, XDG Desktop Portal ScreenCast hooks, and V4L2
//! camera node policy validators.

use crate::DaemonError;

/// Maximum negotiated DMA-BUF video width (`8K UHD`).
pub const MAX_DMABUF_WIDTH: u32 = 7_680;
/// Maximum negotiated DMA-BUF video height (`8K UHD`).
pub const MAX_DMABUF_HEIGHT: u32 = 4_320;
/// Maximum plane count in a multi-planar DMA-BUF descriptor.
pub const MAX_DMABUF_PLANES: u8 = 4;
/// Maximum total backing size for a single DMA-BUF frame (`128 MiB`).
pub const MAX_DMABUF_BYTES: u64 = 134_217_728;
/// Maximum supported V4L2 capture frame rate (Hz).
pub const MAX_V4L2_FPS: u16 = 240;

/// Supported DMA-BUF pixel formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaBufFormat {
    /// Semi-planar YUV 4:2:0 8-bit.
    Nv12,
    /// Semi-planar YUV 4:2:0 10-bit.
    P010,
    /// Packed 32-bit BGRA.
    Bgra8888,
    /// Packed 32-bit RGBA.
    Rgba8888,
    /// Packed 32-bit XRGB.
    Xrgb8888,
}

impl DmaBufFormat {
    /// Returns the minimum bytes per pixel required for the primary plane.
    #[inline]
    #[must_use]
    pub const fn min_bytes_per_pixel(self) -> u32 {
        match self {
            Self::Bgra8888 | Self::Rgba8888 | Self::Xrgb8888 => 4,
            Self::P010 => 2,
            Self::Nv12 => 1,
        }
    }
}

/// Negotiated DMA-BUF video frame descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufVideoDesc {
    /// Frame width in pixels (`1..=MAX_DMABUF_WIDTH`).
    pub width: u32,
    /// Frame height in pixels (`1..=MAX_DMABUF_HEIGHT`).
    pub height: u32,
    /// Number of memory planes (`1..=MAX_DMABUF_PLANES`).
    pub planes: u8,
    /// Number of attached DMA-BUF file descriptors (must equal `planes`).
    pub fd_count: u8,
    /// Per-plane row stride in bytes.
    pub stride_bytes: u32,
    /// Pixel format.
    pub format: DmaBufFormat,
    /// DRM format modifier.
    pub modifier: u64,
}

/// Validates a [`DmaBufVideoDesc`] fail-closed and returns estimated total bytes.
pub const fn validate_dmabuf_video(desc: &DmaBufVideoDesc) -> Result<u64, DaemonError> {
    if desc.width == 0
        || desc.width > MAX_DMABUF_WIDTH
        || desc.height == 0
        || desc.height > MAX_DMABUF_HEIGHT
    {
        return Err(DaemonError::InvalidDmaBuf);
    }
    if desc.planes == 0 || desc.planes > MAX_DMABUF_PLANES || desc.fd_count != desc.planes {
        return Err(DaemonError::InvalidDmaBuf);
    }
    let Some(min_stride) = desc.width.checked_mul(desc.format.min_bytes_per_pixel()) else {
        return Err(DaemonError::Overflow);
    };
    if desc.stride_bytes < min_stride {
        return Err(DaemonError::InvalidDmaBuf);
    }
    let Some(plane_bytes) = (desc.stride_bytes as u64).checked_mul(desc.height as u64) else {
        return Err(DaemonError::Overflow);
    };
    let Some(total_bytes) = plane_bytes.checked_mul(desc.planes as u64) else {
        return Err(DaemonError::Overflow);
    };
    if total_bytes == 0 || total_bytes > MAX_DMABUF_BYTES {
        return Err(DaemonError::InvalidDmaBuf);
    }
    Ok(total_bytes)
}

/// XDG Desktop Portal ScreenCast session request parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenCastRequest {
    /// Must be `true` (explicit interactive user consent).
    pub user_gesture: bool,
    /// Bitmask of source types (`1` = monitor, `2` = window, `4` = virtual).
    pub source_types: u8,
    /// Persistence mode (`0` = none, `1` = transient, `2` = permanent).
    pub persist_mode: u8,
    /// Cursor mode (`1` = hidden, `2` = embedded, `4` = metadata).
    pub cursor_mode: u8,
}

/// Validates an XDG Desktop Portal ScreenCast request fail-closed.
pub const fn validate_screencast_request(req: &ScreenCastRequest) -> Result<(), DaemonError> {
    if !req.user_gesture {
        return Err(DaemonError::ScreenCastDenied);
    }
    if req.source_types == 0 || req.source_types > 7 {
        return Err(DaemonError::ScreenCastDenied);
    }
    if req.persist_mode > 2 {
        return Err(DaemonError::ScreenCastDenied);
    }
    if !matches!(req.cursor_mode, 1 | 2 | 4) {
        return Err(DaemonError::ScreenCastDenied);
    }
    Ok(())
}

/// Policy descriptor for exposing a V4L2 camera node through PipeWire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2CameraPolicy {
    /// Video device index (`/dev/videoN`).
    pub device_index: u16,
    /// Requested width in pixels.
    pub width: u32,
    /// Requested height in pixels.
    pub height: u32,
    /// Requested frame rate in Hz (`1..=MAX_V4L2_FPS`).
    pub fps: u16,
    /// Whether capture streaming is enabled.
    pub allow_capture: bool,
    /// Whether the user granted camera consent.
    pub user_consent: bool,
}

/// Validates a V4L2 camera node policy fail-closed.
pub const fn validate_v4l2_camera_policy(policy: &V4l2CameraPolicy) -> Result<(), DaemonError> {
    if policy.allow_capture && !policy.user_consent {
        return Err(DaemonError::CameraDenied);
    }
    if policy.width == 0
        || policy.width > MAX_DMABUF_WIDTH
        || policy.height == 0
        || policy.height > MAX_DMABUF_HEIGHT
        || policy.fps == 0
        || policy.fps > MAX_V4L2_FPS
    {
        return Err(DaemonError::CameraDenied);
    }
    Ok(())
}
