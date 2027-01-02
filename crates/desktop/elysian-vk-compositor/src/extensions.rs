//! Vulkan 1.3/1.4 feature and extension capability validation for the compositor.

/// Canonical extension name: dynamic rendering without legacy render pass objects.
pub const EXT_DYNAMIC_RENDERING: &str = "VK_KHR_dynamic_rendering";
/// Canonical extension name: descriptor buffers replacing pooled descriptor sets.
pub const EXT_DESCRIPTOR_BUFFER: &str = "VK_EXT_descriptor_buffer";
/// Canonical extension name: timeline semaphores for explicit frame pacing.
pub const EXT_TIMELINE_SEMAPHORE: &str = "VK_KHR_timeline_semaphore";
/// Canonical extension name: zero-copy DMA-BUF external memory import.
pub const EXT_EXTERNAL_MEMORY_DMA_BUF: &str = "VK_EXT_external_memory_dma_buf";
/// Canonical extension name: DRM format modifier negotiation on imported images.
pub const EXT_IMAGE_DRM_FORMAT_MODIFIER: &str = "VK_EXT_image_drm_format_modifier";
/// Canonical extension name: explicit presentation completion wait.
pub const EXT_PRESENT_WAIT: &str = "VK_KHR_present_wait";

/// Packed Vulkan API version tuple `(major, minor, patch)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct VkApiVersion {
    /// Major Vulkan version (`1`).
    pub major: u16,
    /// Minor Vulkan version (`3` or `4`).
    pub minor: u16,
    /// Patch version.
    pub patch: u16,
}

impl VkApiVersion {
    /// Vulkan 1.3.0 baseline.
    pub const V1_3: Self = Self::new(1, 3, 0);
    /// Vulkan 1.4.0 target.
    pub const V1_4: Self = Self::new(1, 4, 0);

    /// Construct a new API version.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// Bitmask of compositor-relevant Vulkan extensions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VkExtensionSet(u32);

impl VkExtensionSet {
    /// `VK_KHR_dynamic_rendering` bit.
    pub const DYNAMIC_RENDERING: u32 = 1 << 0;
    /// `VK_EXT_descriptor_buffer` bit.
    pub const DESCRIPTOR_BUFFER: u32 = 1 << 1;
    /// `VK_KHR_timeline_semaphore` bit.
    pub const TIMELINE_SEMAPHORE: u32 = 1 << 2;
    /// `VK_EXT_external_memory_dma_buf` bit.
    pub const EXTERNAL_MEMORY_DMA_BUF: u32 = 1 << 3;
    /// `VK_EXT_image_drm_format_modifier` bit.
    pub const IMAGE_DRM_FORMAT_MODIFIER: u32 = 1 << 4;
    /// `VK_KHR_present_wait` bit.
    pub const PRESENT_WAIT: u32 = 1 << 5;

    /// Required baseline extensions for zero-copy dynamic-rendering compositing.
    pub const REQUIRED_MASK: u32 = Self::DYNAMIC_RENDERING
        | Self::TIMELINE_SEMAPHORE
        | Self::EXTERNAL_MEMORY_DMA_BUF
        | Self::IMAGE_DRM_FORMAT_MODIFIER;

    /// Recommended full Vulkan 1.3/1.4 extension set including fast paths.
    pub const FULL_MASK: u32 = Self::REQUIRED_MASK | Self::DESCRIPTOR_BUFFER | Self::PRESENT_WAIT;

    /// Empty extension set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Construct an extension set from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Return the underlying bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Return `true` when every bit in `mask` is enabled.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    /// Parse a canonical Vulkan extension name into its bitflag, if recognized.
    #[must_use]
    pub fn flag_from_name(name: &str) -> Option<u32> {
        match name {
            EXT_DYNAMIC_RENDERING => Some(Self::DYNAMIC_RENDERING),
            EXT_DESCRIPTOR_BUFFER => Some(Self::DESCRIPTOR_BUFFER),
            EXT_TIMELINE_SEMAPHORE => Some(Self::TIMELINE_SEMAPHORE),
            EXT_EXTERNAL_MEMORY_DMA_BUF => Some(Self::EXTERNAL_MEMORY_DMA_BUF),
            EXT_IMAGE_DRM_FORMAT_MODIFIER => Some(Self::IMAGE_DRM_FORMAT_MODIFIER),
            EXT_PRESENT_WAIT => Some(Self::PRESENT_WAIT),
            _ => None,
        }
    }

    /// Build a [`VkExtensionSet`] from a slice of advertised extension names.
    #[must_use]
    pub fn from_names(names: &[&str]) -> Self {
        let mut bits = 0u32;
        for name in names {
            if let Some(flag) = Self::flag_from_name(name) {
                bits |= flag;
            }
        }
        Self(bits)
    }
}

/// Errors reported when a Vulkan device does not meet compositor requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VkCapabilityError {
    /// Device API version is below Vulkan 1.3.
    ApiVersionTooOld(VkApiVersion),
    /// One or more required extension bits are missing.
    MissingRequiredExtensions(u32),
}

/// Selected fast-path compositor features negotiated against a physical device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedFeatures {
    /// Negotiated Vulkan API version.
    pub api_version: VkApiVersion,
    /// Enabled descriptor buffer fast path (`VK_EXT_descriptor_buffer`).
    pub use_descriptor_buffer: bool,
    /// Enabled explicit presentation wait (`VK_KHR_present_wait`).
    pub use_present_wait: bool,
    /// Whether Vulkan 1.4 optimizations are active.
    pub vulkan_1_4_ready: bool,
}

/// Validate Vulkan 1.3/1.4 API level and required extensions for compositing.
pub const fn check_device_capabilities(
    api_version: VkApiVersion,
    advertised: VkExtensionSet,
) -> Result<NegotiatedFeatures, VkCapabilityError> {
    if api_version.major < 1 || (api_version.major == 1 && api_version.minor < 3) {
        return Err(VkCapabilityError::ApiVersionTooOld(api_version));
    }
    let mut effective = advertised.bits();
    // Core promotion: Vulkan 1.3 promotes dynamic rendering and timeline semaphores.
    if api_version.major > 1 || api_version.minor >= 3 {
        effective |= VkExtensionSet::DYNAMIC_RENDERING | VkExtensionSet::TIMELINE_SEMAPHORE;
    }
    let missing = VkExtensionSet::REQUIRED_MASK & !effective;
    if missing != 0 {
        return Err(VkCapabilityError::MissingRequiredExtensions(missing));
    }
    let eff = VkExtensionSet::from_bits(effective);
    Ok(NegotiatedFeatures {
        api_version,
        use_descriptor_buffer: eff.contains(VkExtensionSet::DESCRIPTOR_BUFFER),
        use_present_wait: eff.contains(VkExtensionSet::PRESENT_WAIT),
        vulkan_1_4_ready: api_version.major > 1 || api_version.minor >= 4,
    })
}
