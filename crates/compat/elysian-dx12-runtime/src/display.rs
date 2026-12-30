//! `elysia-drm` explicit sync, VRR, HDR10/PQ, `VK_EXT_hdr_metadata`, and
//! `wp_color_management_v1` direct-scanout pacing contracts.

use crate::Dx12RuntimeError;

/// Maximum supported variable refresh rate in Hertz.
pub const MAX_VRR_REFRESH_HZ: u32 = 1_000;
/// Maximum CIE 1931 xy chromaticity coordinate scaled by 50,000 (1.0).
pub const MAX_HDR_PRIMARY_COORD: u32 = 50_000;
/// Maximum mastering display luminance in nits (cd/m^2).
pub const MAX_HDR_LUMINANCE_NITS: u32 = 10_000;
/// Maximum frame-average light level (MaxFALL) in nits.
pub const MAX_HDR_FRAME_AVG_NITS: u32 = 10_000;
/// Minimum swapchain image count for tear-free explicit sync presentation.
pub const MIN_SWAPCHAIN_IMAGES: u32 = 2;
/// Maximum swapchain image count supported by direct-scanout pacing.
pub const MAX_SWAPCHAIN_IMAGES: u32 = 8;

/// Surface color space shared between Vulkan 1.3 and `wp_color_management_v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorSpace {
    /// Standard sRGB (BT.709 primaries).
    Srgb,
    /// Rec.709 SDR video primaries.
    Bt709,
    /// Rec.2020 wide color gamut paired with ST.2084 PQ.
    Bt2020Pq,
    /// Rec.2020 wide color gamut paired with HLG.
    Bt2020Hlg,
    /// Extended linear scRGB (BT.709 primaries, linear EOTF).
    ScRgbLinear,
}

/// Electro-optical transfer function (EOTF) for HDR and SDR surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdrEotf {
    /// Traditional gamma 2.2 SDR curve.
    Gamma22,
    /// SMPTE ST.2084 Perceptual Quantizer (HDR10).
    St2084Pq,
    /// Hybrid Log-Gamma (HLG).
    Hlg,
    /// Linear luminance transfer (scRGB).
    Linear,
}

/// Variable refresh rate bounds and target refresh rate for a display head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrrPacingRange {
    /// Minimum VRR refresh rate in Hz.
    pub min_hz: u32,
    /// Maximum VRR refresh rate in Hz.
    pub max_hz: u32,
    /// Target refresh rate in Hz (ignored only when `enabled == false`).
    pub target_hz: u32,
    /// Whether VRR is active for this scanout configuration.
    pub enabled: bool,
}

/// `VK_EXT_hdr_metadata` payload validated before forwarding to `elysia-drm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VkHdrMetadataExt {
    /// Display primaries (red, green, blue) as CIE 1931 xy scaled by 50,000.
    pub primaries: [(u32, u32); 3],
    /// White point chromaticity as CIE 1931 xy scaled by 50,000.
    pub white_point: (u32, u32),
    /// Maximum mastering display luminance in nits.
    pub max_luminance_nits: u32,
    /// Minimum mastering display luminance in millinits (0.001 cd/m^2).
    pub min_luminance_millinits: u32,
    /// Maximum Content Light Level (MaxCLL) in nits.
    pub max_cll_nits: u32,
    /// Maximum Frame-Average Light Level (MaxFALL) in nits.
    pub max_fall_nits: u32,
    /// Selected transfer function.
    pub eotf: HdrEotf,
}

/// `wp_color_management_v1` surface color description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WpColorMgmtSurface {
    /// Declared Wayland surface color space.
    pub color_space: ColorSpace,
    /// Declared transfer function.
    pub eotf: HdrEotf,
    /// SDR reference white luminance in nits.
    pub sdr_white_nits: u32,
    /// Target display peak luminance in nits.
    pub max_luminance_nits: u32,
}

/// Explicit sync timeline progression state for a swapchain frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExplicitSyncPacing {
    /// Last signaled `DRM_SYNCOBJ_TIMELINE` point.
    pub last_timeline_point: u64,
    /// Next timeline point to signal on present submission.
    pub next_timeline_point: u64,
    /// Previous presentation timestamp in nanoseconds.
    pub last_present_ns: u64,
    /// Requested target presentation timestamp in nanoseconds.
    pub target_present_ns: u64,
    /// Whether the kernel DRM driver exposes explicit syncobj timeline support.
    pub explicit_sync_supported: bool,
}

/// Chosen scanout presentation path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectScanoutMode {
    /// Zero-copy direct scanout onto a DRM CRTC plane.
    DirectScanout,
    /// Compositor-mediated fallback when invariants disallow direct scanout.
    ComposedFallback,
}

/// Validated direct-scanout pacing plan handed to the compositor or DRM backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutPacingPlan {
    /// Direct scanout vs compositor fallback.
    pub mode: DirectScanoutMode,
    /// Active frame budget in nanoseconds derived from target refresh rate.
    pub frame_budget_ns: u64,
    /// Validated VRR enabled state.
    pub vrr_enabled: bool,
    /// Validated HDR10/PQ active flag.
    pub hdr_active: bool,
    /// Timeline point to attach to the commit.
    pub commit_timeline_point: u64,
    /// Target presentation timestamp in nanoseconds.
    pub target_present_ns: u64,
    /// Swapchain image count.
    pub swapchain_images: u32,
}

/// Computes the frame budget in nanoseconds for a non-zero refresh rate.
pub const fn compute_frame_budget_ns(refresh_hz: u32) -> Result<u64, Dx12RuntimeError> {
    if refresh_hz == 0 || refresh_hz > MAX_VRR_REFRESH_HZ {
        return Err(Dx12RuntimeError::InvalidVrrRange);
    }
    Ok(1_000_000_000u64 / (refresh_hz as u64))
}

/// Validates a VRR pacing configuration against hardware-agnostic bounds.
pub const fn validate_vrr_pacing(range: VrrPacingRange) -> Result<(), Dx12RuntimeError> {
    if range.min_hz == 0
        || range.max_hz < range.min_hz
        || range.max_hz > MAX_VRR_REFRESH_HZ
        || range.target_hz == 0
        || range.target_hz > MAX_VRR_REFRESH_HZ
    {
        return Err(Dx12RuntimeError::InvalidVrrRange);
    }
    if range.enabled && (range.target_hz < range.min_hz || range.target_hz > range.max_hz) {
        return Err(Dx12RuntimeError::InvalidVrrRange);
    }
    Ok(())
}

/// Validates `VK_EXT_hdr_metadata` fields without overflow.
pub const fn validate_hdr_metadata(meta: VkHdrMetadataExt) -> Result<(), Dx12RuntimeError> {
    let mut i = 0;
    while i < 3 {
        let (x, y) = meta.primaries[i];
        if x > MAX_HDR_PRIMARY_COORD || y > MAX_HDR_PRIMARY_COORD {
            return Err(Dx12RuntimeError::InvalidHdrMetadata);
        }
        i += 1;
    }
    if meta.white_point.0 > MAX_HDR_PRIMARY_COORD || meta.white_point.1 > MAX_HDR_PRIMARY_COORD {
        return Err(Dx12RuntimeError::InvalidHdrMetadata);
    }
    if meta.max_luminance_nits == 0 || meta.max_luminance_nits > MAX_HDR_LUMINANCE_NITS {
        return Err(Dx12RuntimeError::InvalidHdrMetadata);
    }
    let max_millinits = meta.max_luminance_nits * 1_000;
    if meta.min_luminance_millinits > max_millinits {
        return Err(Dx12RuntimeError::InvalidHdrMetadata);
    }
    if meta.max_cll_nits > meta.max_luminance_nits
        || meta.max_fall_nits > MAX_HDR_FRAME_AVG_NITS
        || meta.max_fall_nits > meta.max_cll_nits
    {
        return Err(Dx12RuntimeError::InvalidHdrMetadata);
    }
    Ok(())
}

/// Validates that `wp_color_management_v1` color space and EOTF match cleanly.
pub const fn validate_color_mgmt_surface(
    surface: WpColorMgmtSurface,
) -> Result<(), Dx12RuntimeError> {
    let eotf_matches = matches!(
        (surface.color_space, surface.eotf),
        (ColorSpace::Srgb | ColorSpace::Bt709, HdrEotf::Gamma22)
            | (ColorSpace::Bt2020Pq, HdrEotf::St2084Pq)
            | (ColorSpace::Bt2020Hlg, HdrEotf::Hlg)
            | (ColorSpace::ScRgbLinear, HdrEotf::Linear)
    );
    if !eotf_matches {
        return Err(Dx12RuntimeError::InvalidColorManagement);
    }
    if surface.max_luminance_nits == 0
        || surface.max_luminance_nits > MAX_HDR_LUMINANCE_NITS
        || surface.sdr_white_nits == 0
        || surface.sdr_white_nits > surface.max_luminance_nits
    {
        return Err(Dx12RuntimeError::InvalidColorManagement);
    }
    Ok(())
}

/// Validates pacing inputs and constructs a deterministic direct-scanout plan.
pub fn plan_direct_scanout_pacing(
    sync: ExplicitSyncPacing,
    vrr: VrrPacingRange,
    hdr: Option<VkHdrMetadataExt>,
    surface: WpColorMgmtSurface,
    swapchain_images: u32,
    fullscreen_exclusive: bool,
) -> Result<ScanoutPacingPlan, Dx12RuntimeError> {
    if !(MIN_SWAPCHAIN_IMAGES..=MAX_SWAPCHAIN_IMAGES).contains(&swapchain_images) {
        return Err(Dx12RuntimeError::InvalidSwapchainImages);
    }
    if sync.next_timeline_point == 0
        || sync.next_timeline_point <= sync.last_timeline_point
        || sync.target_present_ns < sync.last_present_ns
    {
        return Err(Dx12RuntimeError::NonMonotonicSync);
    }
    validate_vrr_pacing(vrr)?;
    validate_color_mgmt_surface(surface)?;

    let mut hdr_active = false;
    if let Some(meta) = hdr {
        validate_hdr_metadata(meta)?;
        if meta.eotf != surface.eotf {
            return Err(Dx12RuntimeError::InvalidColorManagement);
        }
        hdr_active = matches!(
            meta.eotf,
            HdrEotf::St2084Pq | HdrEotf::Hlg | HdrEotf::Linear
        );
    }

    let mode = if sync.explicit_sync_supported && fullscreen_exclusive {
        DirectScanoutMode::DirectScanout
    } else {
        DirectScanoutMode::ComposedFallback
    };

    Ok(ScanoutPacingPlan {
        mode,
        frame_budget_ns: compute_frame_budget_ns(vrr.target_hz)?,
        vrr_enabled: vrr.enabled,
        hdr_active,
        commit_timeline_point: sync.next_timeline_point,
        target_present_ns: sync.target_present_ns,
        swapchain_images,
    })
}
