//! DRM FourCC pixel formats, DMA-BUF modifiers, negotiation, and framebuffer specs.

use crate::KmsError;
use crate::edid::ColorSpace;
use crate::sync::SyncobjPoint;

/// Supported DRM FourCC pixel formats for primary, cursor, and overlay planes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DrmFourcc {
    /// 32-bit opaque BGRX (`XR24`).
    Xrgb8888,
    /// 32-bit alpha BGRA (`AR24`).
    Argb8888,
    /// 32-bit opaque RGBX (`XB24`).
    Xbgr8888,
    /// 32-bit alpha RGBA (`AB24`).
    Abgr8888,
    /// 32-bit packed 10-bit opaque (`XR30`).
    Xrgb2101010,
    /// 32-bit packed 10-bit alpha (`AR30`).
    Argb2101010,
    /// Semi-planar 8-bit 4:2:0 YUV (`NV12`).
    Nv12,
    /// Semi-planar 10-bit 4:2:0 YUV (`P010`).
    P010,
}

impl DrmFourcc {
    /// Returns the canonical little-endian DRM FourCC code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Xrgb8888 => u32::from_le_bytes(*b"XR24"),
            Self::Argb8888 => u32::from_le_bytes(*b"AR24"),
            Self::Xbgr8888 => u32::from_le_bytes(*b"XB24"),
            Self::Abgr8888 => u32::from_le_bytes(*b"AB24"),
            Self::Xrgb2101010 => u32::from_le_bytes(*b"XR30"),
            Self::Argb2101010 => u32::from_le_bytes(*b"AR30"),
            Self::Nv12 => u32::from_le_bytes(*b"NV12"),
            Self::P010 => u32::from_le_bytes(*b"P010"),
        }
    }

    /// Returns the minimum bytes per pixel on the primary plane.
    #[must_use]
    pub const fn primary_bpp(self) -> u32 {
        match self {
            Self::Xrgb8888
            | Self::Argb8888
            | Self::Xbgr8888
            | Self::Abgr8888
            | Self::Xrgb2101010
            | Self::Argb2101010 => 4,
            Self::P010 => 2,
            Self::Nv12 => 1,
        }
    }

    /// Returns `true` when this format carries an alpha channel.
    #[must_use]
    pub const fn has_alpha(self) -> bool {
        matches!(self, Self::Argb8888 | Self::Abgr8888 | Self::Argb2101010)
    }

    /// Returns `true` when this format supports 10-bit HDR10 pipelines.
    #[must_use]
    pub const fn is_hdr_capable(self) -> bool {
        matches!(self, Self::Xrgb2101010 | Self::Argb2101010 | Self::P010)
    }

    /// Returns `true` when this format is planar/semi-planar YUV.
    #[must_use]
    pub const fn is_yuv(self) -> bool {
        matches!(self, Self::Nv12 | Self::P010)
    }
}

/// DRM format modifier identifier (`DRM_FORMAT_MOD_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DrmModifier(pub u64);

impl DrmModifier {
    /// Uncompressed row-major linear layout (`DRM_FORMAT_MOD_LINEAR`).
    pub const LINEAR: Self = Self(0);
    /// Invalid sentinel modifier (`DRM_FORMAT_MOD_INVALID`).
    pub const INVALID: Self = Self(0x00ff_ffff_ffff_ffff);
    /// Representative vendor tiled modifier for AMD GFX11+.
    pub const AMD_GFX11_TILE: Self = Self(0x0200_0000_0000_0001);
    /// Representative vendor tiled modifier for Intel Y-tiled scanout.
    pub const INTEL_Y_TILED: Self = Self(0x0100_0000_0000_0002);
    /// Representative vendor tiled modifier for NVIDIA block-linear 2D.
    pub const NVIDIA_BLOCK_LINEAR_2D: Self = Self(0x0300_0000_0060_6014);

    /// Returns `true` when this modifier denotes linear layout.
    #[must_use]
    pub const fn is_linear(self) -> bool {
        self.0 == Self::LINEAR.0
    }

    /// Returns `true` when this modifier is not [`Self::INVALID`].
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != Self::INVALID.0
    }
}

/// Paired `(DrmFourcc, DrmModifier)` capability advertised by a plane or client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormatModifierEntry {
    /// Pixel format FourCC.
    pub fourcc: DrmFourcc,
    /// Layout modifier.
    pub modifier: DrmModifier,
}

/// Negotiates a mutually supported `(DrmFourcc, DrmModifier)` pair.
///
/// Ignores [`DrmModifier::INVALID`]. When `prefer_non_linear` is `true`, the
/// first matching tiled/compressed modifier in `plane_supported` is preferred
/// over linear layout for optimal GPU scanout bandwidth.
#[must_use]
pub fn negotiate_format_modifier(
    plane_supported: &[FormatModifierEntry],
    client_offered: &[FormatModifierEntry],
    prefer_non_linear: bool,
) -> Option<FormatModifierEntry> {
    let mut linear_fallback: Option<FormatModifierEntry> = None;
    for candidate in plane_supported {
        if !candidate.modifier.is_valid() {
            continue;
        }
        if !client_offered.contains(candidate) {
            continue;
        }
        if prefer_non_linear && candidate.modifier.is_linear() {
            if linear_fallback.is_none() {
                linear_fallback = Some(*candidate);
            }
            continue;
        }
        return Some(*candidate);
    }
    linear_fallback
}

/// Descriptor for a DMA-BUF backed KMS framebuffer submitted for scanout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramebufferSpec {
    /// Unique framebuffer identifier within the compositor session.
    pub id: u32,
    /// Width in pixels (`> 0`).
    pub width: u32,
    /// Height in pixels (`> 0`).
    pub height: u32,
    /// Row stride in bytes on the primary plane.
    pub stride_bytes: u32,
    /// Pixel format.
    pub fourcc: DrmFourcc,
    /// DMA-BUF modifier.
    pub modifier: DrmModifier,
    /// Whether every pixel is guaranteed opaque (ignores alpha channel).
    pub opaque: bool,
    /// Whether the buffer contains protected DRM/content-protected media.
    pub protected: bool,
    /// Declared colorspace of the framebuffer content.
    pub color_space: ColorSpace,
    /// Optional explicit acquire `syncobj` timeline point.
    pub explicit_fence: Option<SyncobjPoint>,
}

impl FramebufferSpec {
    /// Validates non-zero dimensions, valid modifier, and checked stride bounds.
    pub fn validate(&self) -> Result<(), KmsError> {
        if self.id == 0 || self.width == 0 || self.height == 0 {
            return Err(KmsError::InvalidFramebuffer);
        }
        if !self.modifier.is_valid() {
            return Err(KmsError::UnsupportedModifier);
        }
        let min_stride = self
            .width
            .checked_mul(self.fourcc.primary_bpp())
            .ok_or(KmsError::Overflow)?;
        if self.stride_bytes < min_stride {
            return Err(KmsError::InvalidFramebuffer);
        }
        if self.stride_bytes.checked_mul(self.height).is_none() {
            return Err(KmsError::Overflow);
        }
        Ok(())
    }

    /// Returns the paired `(fourcc, modifier)` entry for negotiation.
    #[must_use]
    pub const fn format_entry(&self) -> FormatModifierEntry {
        FormatModifierEntry {
            fourcc: self.fourcc,
            modifier: self.modifier,
        }
    }
}
