//! DXC/DXIL, Agility SDK, and Ray Tracing capability negotiation plus
//! graceful addon mediation (`RenoDX`, `FSR-FG`, `Streamline`, `Aftermath`)
//! across Lavapipe, AMD Radeon iGPU, and opt-in RTX 4090 profiles.

use crate::Dx12RuntimeError;

/// Maximum supported DXIL shader model major version.
pub const MAX_SHADER_MODEL_MAJOR: u8 = 6;
/// Maximum supported DXIL shader model minor version.
pub const MAX_SHADER_MODEL_MINOR: u8 = 9;
/// Minimum Agility SDK version accepted by the runtime.
pub const MIN_AGILITY_SDK_VERSION: u32 = 600;
/// Maximum Agility SDK version accepted by the runtime.
pub const MAX_AGILITY_SDK_VERSION: u32 = 799;
/// Maximum ray-tracing recursion depth allowed by Vulkan 1.3 negotiation.
pub const MAX_RT_RECURSION_DEPTH: u32 = 31;

/// Target GPU backend class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuBackendKind {
    /// CPU Vulkan software rasterizer (Lavapipe).
    Lavapipe,
    /// Integrated AMD Radeon GPU (`RADV`, e.g. Radeon 610M).
    AmdRadeonIgpu,
    /// Discrete NVIDIA RTX 4090 (requires explicit opt-in to claim).
    NvidiaRtx4090OptIn,
}

/// Honest hardware availability status reported by negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareGateStatus {
    /// Native backend features are active and validated.
    Active,
    /// Running via software or degraded fallback path.
    FallbackEmulated,
    /// Blocked pending attached silicon or explicit user opt-in (`DAB-638`).
    HardwareBlocked,
}

/// DXIL shader model version (`major.minor`, e.g. `6.6` or `6.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DxilShaderModel {
    /// Major shader model version (must equal `6` for DXIL).
    pub major: u8,
    /// Minor shader model version (`0..=MAX_SHADER_MODEL_MINOR`).
    pub minor: u8,
}

/// Vulkan 1.3 feature flags observed on the selected physical device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vulkan13Features {
    /// `VK_KHR_ray_query` availability.
    pub ray_query: bool,
    /// `VK_KHR_ray_tracing_pipeline` availability.
    pub ray_tracing_pipeline: bool,
    /// `VK_EXT_hdr_metadata` availability.
    pub hdr_metadata: bool,
    /// `wp_color_management_v1` compositor protocol availability.
    pub wp_color_management: bool,
    /// `VK_EXT_device_fault` availability.
    pub device_fault: bool,
    /// `VK_KHR_synchronization2` / explicit timeline sync availability.
    pub explicit_sync: bool,
    /// Maximum ray-tracing recursion depth advertised by the device.
    pub max_rt_recursion_depth: u32,
}

/// Backend profile presented to capability negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendProfile {
    /// Target backend kind.
    pub kind: GpuBackendKind,
    /// PCI vendor ID (e.g. `0x1002` AMD, `0x10DE` NVIDIA, `0x10005` Lavapipe).
    pub vendor_id: u32,
    /// PCI device ID.
    pub device_id: u32,
    /// Highest DXIL shader model the translator can emit for this backend.
    pub max_shader_model: DxilShaderModel,
    /// Vulkan 1.3 extension flags.
    pub vk_features: Vulkan13Features,
    /// Whether the caller explicitly opted in to claiming an RTX 4090 device.
    pub opt_in_nvidia: bool,
}

/// Workload Agility SDK and DXIL capability request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgilitySdkRequest {
    /// Requested Agility SDK version (`600..=799`).
    pub sdk_version: u32,
    /// Minimum DXIL shader model required by the workload.
    pub min_shader_model: DxilShaderModel,
    /// Whether the workload requests inline or pipeline ray tracing.
    pub require_ray_tracing: bool,
    /// Requested ray-tracing recursion depth (`0..=31`).
    pub requested_rt_recursion: u32,
    /// Whether HDR10/PQ output is requested.
    pub request_hdr: bool,
}

/// Negotiated ray-tracing capability summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RayTracingCaps {
    /// Tier `0` (none), `1` (inline `VK_KHR_ray_query`), or `2` (pipeline + query).
    pub tier: u8,
    /// Effective recursion depth clamped to hardware and runtime bounds.
    pub effective_recursion_depth: u32,
}

/// Optional graphics/telemetry middleware addons mediated by the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddonKind {
    /// RenoDX HDR shader tone-mapping and calibration layer.
    RenoDx,
    /// FidelityFX Super Resolution Frame Generation (FSR-FG).
    FsrFrameGen,
    /// Vendor frame-pacing / upscaling bridge (Streamline).
    Streamline,
    /// Crash-dump / GPU breadcrumbing telemetry (Aftermath).
    Aftermath,
}

/// Mediation outcome for an optional addon on the selected backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddonDisposition {
    /// Addon is natively supported and enabled.
    Enabled,
    /// Running with a portable, degraded fallback implementation.
    DegradedFallback,
    /// Cleanly disabled because the backend lacks required support.
    DisabledUnsupported,
    /// Blocked on opt-in or attached vendor silicon (`DAB-638`).
    HardwareBlocked,
}

/// Final negotiated capabilities returned to `vkd3d-proton` / caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dx12NegotiatedCaps {
    /// Backend selected for execution.
    pub backend: GpuBackendKind,
    /// Honest hardware gate status.
    pub gate_status: HardwareGateStatus,
    /// Whether the requested DXIL shader model is satisfied.
    pub shader_model_supported: bool,
    /// Negotiated ray-tracing tier and recursion depth.
    pub ray_tracing: RayTracingCaps,
    /// Whether HDR10/PQ path is active end-to-end.
    pub hdr_enabled: bool,
    /// Addon disposition for RenoDX.
    pub renodx: AddonDisposition,
    /// Addon disposition for FSR-FG.
    pub fsr_fg: AddonDisposition,
    /// Addon disposition for Streamline.
    pub streamline: AddonDisposition,
    /// Addon disposition for Aftermath.
    pub aftermath: AddonDisposition,
}

/// Returns `true` when `requested` is valid DXIL 6.x and within `backend_max`.
pub const fn is_shader_model_supported(
    requested: DxilShaderModel,
    backend_max: DxilShaderModel,
) -> bool {
    if requested.major != MAX_SHADER_MODEL_MAJOR
        || backend_max.major != MAX_SHADER_MODEL_MAJOR
        || requested.minor > MAX_SHADER_MODEL_MINOR
        || backend_max.minor > MAX_SHADER_MODEL_MINOR
    {
        return false;
    }
    requested.minor <= backend_max.minor
}

/// Validates an Agility SDK request against runtime policy limits.
pub const fn validate_agility_request(req: AgilitySdkRequest) -> Result<(), Dx12RuntimeError> {
    if req.sdk_version < MIN_AGILITY_SDK_VERSION || req.sdk_version > MAX_AGILITY_SDK_VERSION {
        return Err(Dx12RuntimeError::InvalidAgilityRequest);
    }
    if req.min_shader_model.major != MAX_SHADER_MODEL_MAJOR
        || req.min_shader_model.minor > MAX_SHADER_MODEL_MINOR
    {
        return Err(Dx12RuntimeError::InvalidAgilityRequest);
    }
    if req.requested_rt_recursion > MAX_RT_RECURSION_DEPTH {
        return Err(Dx12RuntimeError::InvalidAgilityRequest);
    }
    Ok(())
}

/// Negotiates the DX12 ray-tracing tier from Vulkan 1.3 feature flags.
pub const fn negotiate_rt_tier(features: Vulkan13Features) -> u8 {
    if features.ray_tracing_pipeline && features.ray_query {
        2
    } else if features.ray_query {
        1
    } else {
        0
    }
}

/// Mediates an optional addon gracefully across backend profiles.
pub const fn mediate_addon(
    addon: AddonKind,
    backend: GpuBackendKind,
    vk: Vulkan13Features,
    opt_in_nvidia: bool,
) -> AddonDisposition {
    match addon {
        AddonKind::RenoDx => {
            if vk.hdr_metadata && vk.wp_color_management {
                AddonDisposition::Enabled
            } else {
                AddonDisposition::DegradedFallback
            }
        }
        AddonKind::FsrFrameGen => match backend {
            GpuBackendKind::NvidiaRtx4090OptIn if !opt_in_nvidia => {
                AddonDisposition::HardwareBlocked
            }
            GpuBackendKind::Lavapipe => AddonDisposition::DegradedFallback,
            GpuBackendKind::AmdRadeonIgpu | GpuBackendKind::NvidiaRtx4090OptIn => {
                if vk.explicit_sync {
                    AddonDisposition::Enabled
                } else {
                    AddonDisposition::DegradedFallback
                }
            }
        },
        AddonKind::Streamline => match backend {
            GpuBackendKind::NvidiaRtx4090OptIn => AddonDisposition::HardwareBlocked,
            GpuBackendKind::Lavapipe | GpuBackendKind::AmdRadeonIgpu => {
                AddonDisposition::DisabledUnsupported
            }
        },
        AddonKind::Aftermath => match backend {
            GpuBackendKind::NvidiaRtx4090OptIn => AddonDisposition::HardwareBlocked,
            GpuBackendKind::Lavapipe | GpuBackendKind::AmdRadeonIgpu => {
                if vk.device_fault {
                    AddonDisposition::DegradedFallback
                } else {
                    AddonDisposition::DisabledUnsupported
                }
            }
        },
    }
}

/// Negotiates DX12 runtime capabilities for the supplied backend and request.
///
/// Refuses to claim `NvidiaRtx4090OptIn` silently when `profile.opt_in_nvidia`
/// is `false`, returning [`Dx12RuntimeError::HardwareBlocked`].
pub const fn negotiate_dx12_caps(
    profile: BackendProfile,
    req: AgilitySdkRequest,
) -> Result<Dx12NegotiatedCaps, Dx12RuntimeError> {
    if let Err(err) = validate_agility_request(req) {
        return Err(err);
    }
    if matches!(profile.kind, GpuBackendKind::NvidiaRtx4090OptIn) && !profile.opt_in_nvidia {
        return Err(Dx12RuntimeError::HardwareBlocked);
    }

    let shader_model_supported =
        is_shader_model_supported(req.min_shader_model, profile.max_shader_model);
    let tier = negotiate_rt_tier(profile.vk_features);
    let clamped_hw_depth = if profile.vk_features.max_rt_recursion_depth > MAX_RT_RECURSION_DEPTH {
        MAX_RT_RECURSION_DEPTH
    } else {
        profile.vk_features.max_rt_recursion_depth
    };
    let effective_recursion_depth = if tier == 0 {
        0
    } else if req.requested_rt_recursion < clamped_hw_depth {
        req.requested_rt_recursion
    } else {
        clamped_hw_depth
    };

    let gate_status = match profile.kind {
        GpuBackendKind::Lavapipe => HardwareGateStatus::FallbackEmulated,
        GpuBackendKind::AmdRadeonIgpu => HardwareGateStatus::Active,
        GpuBackendKind::NvidiaRtx4090OptIn => HardwareGateStatus::HardwareBlocked,
    };

    let hdr_enabled = req.request_hdr
        && profile.vk_features.hdr_metadata
        && profile.vk_features.wp_color_management;

    Ok(Dx12NegotiatedCaps {
        backend: profile.kind,
        gate_status,
        shader_model_supported,
        ray_tracing: RayTracingCaps {
            tier,
            effective_recursion_depth,
        },
        hdr_enabled,
        renodx: mediate_addon(
            AddonKind::RenoDx,
            profile.kind,
            profile.vk_features,
            profile.opt_in_nvidia,
        ),
        fsr_fg: mediate_addon(
            AddonKind::FsrFrameGen,
            profile.kind,
            profile.vk_features,
            profile.opt_in_nvidia,
        ),
        streamline: mediate_addon(
            AddonKind::Streamline,
            profile.kind,
            profile.vk_features,
            profile.opt_in_nvidia,
        ),
        aftermath: mediate_addon(
            AddonKind::Aftermath,
            profile.kind,
            profile.vk_features,
            profile.opt_in_nvidia,
        ),
    })
}
