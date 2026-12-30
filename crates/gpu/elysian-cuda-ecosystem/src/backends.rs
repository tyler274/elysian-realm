//! Cross-vendor Vulkan backend capability matrix and fail-closed gating.

use crate::EcosystemError;

/// Total number of modeled Vulkan backends.
pub const BACKEND_COUNT: usize = 6;

/// Mask of all defined capability feature bits.
pub const ALL_KNOWN_FEATURE_BITS: u32 = 2047;

/// Bitflag constants describing Vulkan backend compute capabilities.
pub struct BackendFeature;

impl BackendFeature {
    /// Core compute shader dispatch support.
    pub const COMPUTE_SHADER: u32 = 1 << 0;
    /// IEEE 754 half-precision (`f16`) arithmetic support.
    pub const FP16: u32 = 1 << 1;
    /// IEEE 754 double-precision (`f64`) arithmetic support.
    pub const FP64: u32 = 1 << 2;
    /// Packed 8-bit integer dot-product instructions.
    pub const INT8_DOT: u32 = 1 << 3;
    /// Subgroup balloting, shuffle, and reduction operations.
    pub const SUBGROUP_OPS: u32 = 1 << 4;
    /// 64-bit buffer device address pointers.
    pub const BUFFER_DEVICE_ADDRESS: u32 = 1 << 5;
    /// Timeline semaphores for CUDA stream/event ordering.
    pub const TIMELINE_SEMAPHORE: u32 = 1 << 6;
    /// Cooperative matrix instructions (`VK_KHR_cooperative_matrix`).
    pub const COOP_MATRIX: u32 = 1 << 7;
    /// Linux DMA-BUF external memory import/export.
    pub const EXTERNAL_MEMORY_DMABUF: u32 = 1 << 8;
    /// Windows external memory handle import/export.
    pub const EXTERNAL_MEMORY_WIN32: u32 = 1 << 9;
    /// Vulkan portability subset translation layer (MoltenVK).
    pub const PORTABILITY_SUBSET: u32 = 1 << 10;
}

/// Supported cross-vendor Vulkan backend identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendKind {
    /// Mesa Lavapipe CPU reference Vulkan rasterizer/compute driver.
    Lavapipe,
    /// Mesa AMD RADV open-source Vulkan driver.
    AmdRadv,
    /// Mesa Intel ANV open-source Vulkan driver.
    IntelAnv,
    /// NVIDIA Vulkan driver.
    NvidiaVulkan,
    /// MoltenVK Vulkan-on-Metal portability layer for macOS.
    MoltenVk,
    /// Windows Vulkan ICD backend.
    WindowsVulkan,
}

impl BackendKind {
    /// Canonical ordered list of all modeled backends.
    pub const ALL: [Self; BACKEND_COUNT] = [
        Self::Lavapipe,
        Self::AmdRadv,
        Self::IntelAnv,
        Self::NvidiaVulkan,
        Self::MoltenVk,
        Self::WindowsVulkan,
    ];

    /// Stable lowercase identifier used in JSON manifests and ratchets.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lavapipe => "lavapipe",
            Self::AmdRadv => "amd-radv",
            Self::IntelAnv => "intel-anv",
            Self::NvidiaVulkan => "nvidia-vulkan",
            Self::MoltenVk => "moltenvk",
            Self::WindowsVulkan => "windows-vulkan",
        }
    }

    /// Dense array index in `0..BACKEND_COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Lavapipe => 0,
            Self::AmdRadv => 1,
            Self::IntelAnv => 2,
            Self::NvidiaVulkan => 3,
            Self::MoltenVk => 4,
            Self::WindowsVulkan => 5,
        }
    }

    /// Parse a backend identifier from its canonical string name.
    pub fn parse(name: &str) -> Result<Self, EcosystemError> {
        match name {
            "lavapipe" => Ok(Self::Lavapipe),
            "amd-radv" => Ok(Self::AmdRadv),
            "intel-anv" => Ok(Self::IntelAnv),
            "nvidia-vulkan" => Ok(Self::NvidiaVulkan),
            "moltenvk" => Ok(Self::MoltenVk),
            "windows-vulkan" => Ok(Self::WindowsVulkan),
            _ => Err(EcosystemError::UnknownBackend {
                name: name.to_string(),
            }),
        }
    }
}

/// Classification of a backend's execution tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendTier {
    /// Software CPU reference implementation runnable in headless CI.
    ReferenceCpu,
    /// Native discrete GPU driver.
    ProductionDiscrete,
    /// Native integrated GPU driver.
    ProductionIntegrated,
    /// API translation portability layer.
    PortabilityLayer,
}

/// Static capability profile for a Vulkan backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendCaps {
    /// Backend identifier.
    pub kind: BackendKind,
    /// Execution tier classification.
    pub tier: BackendTier,
    /// Primary operating system family (`"linux"`, `"macos"`, `"windows"`).
    pub os_family: &'static str,
    /// True when executing real kernels requires physical GPU hardware.
    pub requires_hardware: bool,
    /// Linear ticket tracking physical hardware availability, if blocked.
    pub hardware_blocked_ticket: Option<&'static str>,
    /// Supported `BackendFeature` bitmask.
    pub features: u32,
    /// Maximum guaranteed invocations per compute workgroup.
    pub max_workgroup_invocations: u32,
    /// Maximum guaranteed shared memory per workgroup in bytes.
    pub max_shared_memory_bytes: u32,
}

impl BackendCaps {
    /// Returns true if all bits in `required` are present in `self.features`.
    #[must_use]
    pub const fn supports(&self, required: u32) -> bool {
        (self.features & required) == required
    }

    /// Fail-closed validation that `required` features are supported.
    pub const fn check_requirements(&self, required: u32) -> Result<(), EcosystemError> {
        let missing = required & !self.features;
        if missing == 0 {
            Ok(())
        } else {
            Err(EcosystemError::UnsupportedFeatures {
                backend: self.kind,
                missing_bits: missing,
            })
        }
    }
}

/// Returns the capability profile for the specified backend.
#[must_use]
pub const fn backend_caps(kind: BackendKind) -> BackendCaps {
    match kind {
        BackendKind::Lavapipe => BackendCaps {
            kind,
            tier: BackendTier::ReferenceCpu,
            os_family: "linux",
            requires_hardware: false,
            hardware_blocked_ticket: None,
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::FP64
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 32768,
        },
        BackendKind::AmdRadv => BackendCaps {
            kind,
            tier: BackendTier::ProductionDiscrete,
            os_family: "linux",
            requires_hardware: true,
            hardware_blocked_ticket: Some("DAB-638"),
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::FP64
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE
                | BackendFeature::COOP_MATRIX
                | BackendFeature::EXTERNAL_MEMORY_DMABUF,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 65536,
        },
        BackendKind::IntelAnv => BackendCaps {
            kind,
            tier: BackendTier::ProductionIntegrated,
            os_family: "linux",
            requires_hardware: true,
            hardware_blocked_ticket: Some("DAB-638"),
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE
                | BackendFeature::EXTERNAL_MEMORY_DMABUF,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 65536,
        },
        BackendKind::NvidiaVulkan => BackendCaps {
            kind,
            tier: BackendTier::ProductionDiscrete,
            os_family: "linux",
            requires_hardware: true,
            hardware_blocked_ticket: Some("DAB-638"),
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::FP64
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE
                | BackendFeature::COOP_MATRIX
                | BackendFeature::EXTERNAL_MEMORY_DMABUF,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 49152,
        },
        BackendKind::MoltenVk => BackendCaps {
            kind,
            tier: BackendTier::PortabilityLayer,
            os_family: "macos",
            requires_hardware: true,
            hardware_blocked_ticket: Some("DAB-638"),
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::TIMELINE_SEMAPHORE
                | BackendFeature::PORTABILITY_SUBSET,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 32768,
        },
        BackendKind::WindowsVulkan => BackendCaps {
            kind,
            tier: BackendTier::ProductionDiscrete,
            os_family: "windows",
            requires_hardware: true,
            hardware_blocked_ticket: Some("DAB-638"),
            features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::FP64
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE
                | BackendFeature::EXTERNAL_MEMORY_WIN32,
            max_workgroup_invocations: 1024,
            max_shared_memory_bytes: 49152,
        },
    }
}

/// Returns the complete capability matrix ordered by `BackendKind::ALL`.
#[must_use]
pub const fn default_backend_matrix() -> [BackendCaps; BACKEND_COUNT] {
    [
        backend_caps(BackendKind::Lavapipe),
        backend_caps(BackendKind::AmdRadv),
        backend_caps(BackendKind::IntelAnv),
        backend_caps(BackendKind::NvidiaVulkan),
        backend_caps(BackendKind::MoltenVk),
        backend_caps(BackendKind::WindowsVulkan),
    ]
}

/// Lists backends that satisfy `required_features` and optional `software_only` filter.
#[must_use]
pub fn eligible_backends(required_features: u32, software_only: bool) -> Vec<BackendKind> {
    let mut out = Vec::new();
    for caps in default_backend_matrix() {
        if software_only && caps.requires_hardware {
            continue;
        }
        if caps.supports(required_features) {
            out.push(caps.kind);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_roundtrip_and_indices() {
        for (expected_idx, kind) in BackendKind::ALL.iter().copied().enumerate() {
            assert_eq!(kind.index(), expected_idx);
            assert_eq!(BackendKind::parse(kind.as_str()).unwrap(), kind);
        }
        assert!(BackendKind::parse("nonexistent").is_err());
    }

    #[test]
    fn lavapipe_is_sole_software_backend() {
        let software = eligible_backends(BackendFeature::COMPUTE_SHADER, true);
        assert_eq!(software, vec![BackendKind::Lavapipe]);
    }

    #[test]
    fn coop_matrix_gates_out_software_and_portability() {
        let caps = backend_caps(BackendKind::Lavapipe);
        assert!(
            caps.check_requirements(BackendFeature::COOP_MATRIX)
                .is_err()
        );
        let eligible = eligible_backends(BackendFeature::COOP_MATRIX, false);
        assert_eq!(
            eligible,
            vec![BackendKind::AmdRadv, BackendKind::NvidiaVulkan]
        );
    }

    #[test]
    fn all_feature_bits_match_mask() {
        let combined = BackendFeature::COMPUTE_SHADER
            | BackendFeature::FP16
            | BackendFeature::FP64
            | BackendFeature::INT8_DOT
            | BackendFeature::SUBGROUP_OPS
            | BackendFeature::BUFFER_DEVICE_ADDRESS
            | BackendFeature::TIMELINE_SEMAPHORE
            | BackendFeature::COOP_MATRIX
            | BackendFeature::EXTERNAL_MEMORY_DMABUF
            | BackendFeature::EXTERNAL_MEMORY_WIN32
            | BackendFeature::PORTABILITY_SUBSET;
        assert_eq!(combined, ALL_KNOWN_FEATURE_BITS);
        for caps in default_backend_matrix() {
            assert_eq!(caps.features & !ALL_KNOWN_FEATURE_BITS, 0);
        }
    }
}
