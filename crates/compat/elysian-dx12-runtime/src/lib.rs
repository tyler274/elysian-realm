//! Clean-room DX12 / Agility SDK runtime mediation contracts (`DAB-1718`, Milestone M39.3).
//!
//! Mediates Windows DX12 workloads over `vkd3d-proton` and Vulkan 1.3 with
//! `#![forbid(unsafe_code)]` and zero external runtime or C dependencies:
//!
//! - `elysia-drm` explicit sync, VRR, HDR10/PQ, `VK_EXT_hdr_metadata`, and
//!   `wp_color_management_v1` direct-scanout pacing (`display`).
//! - `MEM_WRITE_WATCH` coherent heap dirty-page tracking (`write_watch`).
//! - DXC/DXIL, Agility SDK, and Ray Tracing negotiation plus RenoDX, FSR-FG,
//!   Streamline, and Aftermath mediation (`capabilities`).
//! - Deterministic shader cache lifecycle under `/agents/elysian/host/cache`
//!   (`shader_cache`).
//! - Lock-free absorbing pipeline/device fault latch (`latch`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod capabilities;
pub mod display;
pub mod latch;
pub mod shader_cache;
pub mod write_watch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use capabilities::{
    AddonDisposition, AddonKind, AgilitySdkRequest, BackendProfile, Dx12NegotiatedCaps,
    DxilShaderModel, GpuBackendKind, HardwareGateStatus, MAX_AGILITY_SDK_VERSION,
    MAX_RT_RECURSION_DEPTH, MAX_SHADER_MODEL_MAJOR, MAX_SHADER_MODEL_MINOR,
    MIN_AGILITY_SDK_VERSION, RayTracingCaps, Vulkan13Features, is_shader_model_supported,
    mediate_addon, negotiate_dx12_caps, negotiate_rt_tier, validate_agility_request,
};
pub use display::{
    ColorSpace, DirectScanoutMode, ExplicitSyncPacing, HdrEotf, MAX_HDR_FRAME_AVG_NITS,
    MAX_HDR_LUMINANCE_NITS, MAX_HDR_PRIMARY_COORD, MAX_SWAPCHAIN_IMAGES, MAX_VRR_REFRESH_HZ,
    MIN_SWAPCHAIN_IMAGES, ScanoutPacingPlan, VkHdrMetadataExt, VrrPacingRange, WpColorMgmtSurface,
    compute_frame_budget_ns, plan_direct_scanout_pacing, validate_color_mgmt_surface,
    validate_hdr_metadata, validate_vrr_pacing,
};
pub use latch::{
    AtomicDx12Latch, DX12_COMPILED_MASK, DX12_EPOCH_MASK, DX12_EPOCH_SHIFT, DX12_FAULT_BIT,
    pack_dx12_latch, unpack_dx12_latch,
};
pub use shader_cache::{
    CACHE_FORMAT_MAGIC, CACHE_FORMAT_VERSION, CACHE_HEADER_BYTES, CACHE_KEY_HEX_LEN,
    CacheEntryMeta, CacheIndex, DEFAULT_CACHE_ROOT, EvictionSummary, MAX_CACHE_ENTRIES,
    MAX_CACHE_ENTRY_BYTES, MAX_CACHE_TOTAL_BYTES, compute_pipeline_cache_key, decode_cache_header,
    encode_cache_header, format_cache_key_hex, is_lower_hex_byte, sha256_bytes, validate_cache_key,
    validate_cache_root,
};
pub use write_watch::{
    MAX_DIRTY_BATCH, MAX_HEAP_PAGES, PAGE_SIZE_BYTES, WriteWatchHeapConfig, WriteWatchStats,
    WriteWatchTracker, align_up_page, range_to_page_span,
};

/// Errors produced by DX12 runtime validation, pacing, cache, and heap hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dx12RuntimeError {
    /// VRR refresh range or target refresh rate was out of bounds.
    InvalidVrrRange,
    /// HDR10/PQ mastering display or content luminance metadata was invalid.
    InvalidHdrMetadata,
    /// `wp_color_management_v1` surface color space and EOTF disagreed or overflowed.
    InvalidColorManagement,
    /// Explicit sync timeline point or presentation timestamp regressed.
    NonMonotonicSync,
    /// Swapchain image count fell outside supported bounds.
    InvalidSwapchainImages,
    /// Write-watch heap configuration was invalid or exceeded page limits.
    InvalidHeapConfig,
    /// Write-watch address, offset, or range overflowed or was out of bounds.
    InvalidHeapRange,
    /// Write-watch output batch capacity was zero or exceeded [`MAX_DIRTY_BATCH`].
    InvalidDirtyBatch,
    /// Agility SDK version, DXIL shader model, or ray-tracing recursion limit was invalid.
    InvalidAgilityRequest,
    /// Requested backend requires explicit hardware opt-in or attached silicon.
    HardwareBlocked,
    /// Shader cache root escaped `/agents/elysian/host/cache` or was malformed.
    InvalidCacheRoot,
    /// Shader cache key was not 64 lowercase ASCII hex digits.
    InvalidCacheKey,
    /// Shader cache header magic, version, reserved bits, or size were invalid.
    InvalidCacheHeader,
    /// Shader cache entry exceeded [`MAX_CACHE_ENTRY_BYTES`].
    CacheEntryTooLarge,
    /// Arithmetic overflow occurred during bounds or budget computation.
    ArithmeticOverflow,
}
