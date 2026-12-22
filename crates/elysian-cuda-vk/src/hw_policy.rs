//! Pure-safe hardware GPU selection, memory-tier ranking, queue family
//! discovery, Vulkan API version negotiation, and chunked DMA staging planner.

#![forbid(unsafe_code)]

/// Vulkan `VK_API_VERSION_1_2` macro value.
pub const VK_API_VERSION_1_2: u32 = (1 << 22) | (2 << 12);
/// Vulkan `VK_API_VERSION_1_3` macro value.
pub const VK_API_VERSION_1_3: u32 = (1 << 22) | (3 << 12);

/// Vulkan `VkPhysicalDeviceType` constants.
pub const VK_DEVICE_TYPE_INTEGRATED_GPU: u32 = 1;
pub const VK_DEVICE_TYPE_DISCRETE_GPU: u32 = 2;
pub const VK_DEVICE_TYPE_VIRTUAL_GPU: u32 = 3;
pub const VK_DEVICE_TYPE_CPU: u32 = 4;

/// Vulkan `VkMemoryPropertyFlagBits`.
pub const VK_MEM_DEVICE_LOCAL: u32 = 0x1;
pub const VK_MEM_HOST_VISIBLE: u32 = 0x2;
pub const VK_MEM_HOST_COHERENT: u32 = 0x4;

/// Vulkan `VkQueueFlagBits`.
pub const VK_QUEUE_GRAPHICS: u32 = 0x1;
pub const VK_QUEUE_COMPUTE: u32 = 0x2;
pub const VK_QUEUE_TRANSFER: u32 = 0x4;

/// Default maximum DMA staging buffer chunk size (16 MiB).
pub const DEFAULT_STAGING_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

/// Known GPU PCI vendor identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    /// NVIDIA (`0x10DE`).
    Nvidia,
    /// AMD (`0x1002`).
    Amd,
    /// Intel (`0x8086`).
    Intel,
    /// Qualcomm (`0x5143`).
    Qualcomm,
    /// Any other PCI vendor identifier.
    Other(u32),
}

impl Vendor {
    /// Map a raw Vulkan `vendorID` / PCI vendor ID into `Vendor`.
    #[must_use]
    pub const fn from_pci_id(id: u32) -> Self {
        match id {
            0x10DE => Self::Nvidia,
            0x1002 => Self::Amd,
            0x8086 => Self::Intel,
            0x5143 => Self::Qualcomm,
            other => Self::Other(other),
        }
    }

    /// Return the canonical PCI vendor ID when known.
    #[must_use]
    pub const fn pci_id(self) -> u32 {
        match self {
            Self::Nvidia => 0x10DE,
            Self::Amd => 0x1002,
            Self::Intel => 0x8086,
            Self::Qualcomm => 0x5143,
            Self::Other(id) => id,
        }
    }

    /// Short lowercase display/env name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Intel => "intel",
            Self::Qualcomm => "qualcomm",
            Self::Other(_) => "other",
        }
    }

    /// Parse a vendor name from `ELYSIAN_CUDA_VK_BACKEND`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "nvidia" | "nv" => Some(Self::Nvidia),
            "amd" | "radv" | "radeon" => Some(Self::Amd),
            "intel" | "anv" => Some(Self::Intel),
            "qualcomm" | "turnip" | "adreno" => Some(Self::Qualcomm),
            _ => None,
        }
    }

    /// Whether a raw Vulkan `vendorID` matches this vendor.
    #[must_use]
    pub const fn matches_id(self, vendor_id: u32) -> bool {
        self.pci_id() == vendor_id
    }
}

/// Device selection mode parsed from `ELYSIAN_CUDA_VK_BACKEND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendMode {
    /// Prefer discrete > integrated > virtual > CPU (Lavapipe fallback).
    Auto,
    /// Require a non-CPU hardware GPU; fail closed if none exists.
    HardwareOnly,
    /// Require a non-CPU GPU matching the specified vendor; fail closed if absent.
    Vendor(Vendor),
    /// Require a CPU software ICD (Mesa Lavapipe); fail closed if absent.
    LavapipeOnly,
}

impl BackendMode {
    /// Parse `ELYSIAN_CUDA_VK_BACKEND` value (defaults to `Auto` when unset/empty).
    pub fn from_env_str(raw: Option<&str>) -> Result<Self, &'static str> {
        let Some(val) = raw else {
            return Ok(Self::Auto);
        };
        let norm = val.trim().to_ascii_lowercase();
        if norm.is_empty() || norm == "auto" {
            return Ok(Self::Auto);
        }
        match norm.as_str() {
            "hw" | "hardware" | "hardware-only" | "hardware_only" | "gpu" => Ok(Self::HardwareOnly),
            "lavapipe" | "cpu" | "sw" | "software" => Ok(Self::LavapipeOnly),
            other => Vendor::parse_name(other)
                .map(Self::Vendor)
                .ok_or("unknown ELYSIAN_CUDA_VK_BACKEND value"),
        }
    }
}

/// Minimal physical-device descriptor for policy ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateDevice {
    pub vendor_id: u32,
    pub device_type: u32,
}

/// Strict ranking score: Discrete (3) > Integrated (2) > Virtual (1) > CPU (0).
#[must_use]
pub const fn device_type_rank(device_type: u32) -> u8 {
    match device_type {
        VK_DEVICE_TYPE_DISCRETE_GPU => 3,
        VK_DEVICE_TYPE_INTEGRATED_GPU => 2,
        VK_DEVICE_TYPE_VIRTUAL_GPU => 1,
        VK_DEVICE_TYPE_CPU => 0,
        _ => 0,
    }
}

/// Select the best physical device matching `mode`.
///
/// `BackendMode::HardwareOnly` and `BackendMode::Vendor(_)` fail closed rather
/// than silently falling back to `VK_PHYSICAL_DEVICE_TYPE_CPU`.
pub fn select_device(
    candidates: &[CandidateDevice],
    mode: BackendMode,
) -> Result<usize, &'static str> {
    if candidates.is_empty() {
        return Err("no Vulkan physical devices available");
    }
    let mut best: Option<(usize, u8)> = None;
    for (idx, dev) in candidates.iter().enumerate() {
        let eligible = match mode {
            BackendMode::Auto => true,
            BackendMode::HardwareOnly => dev.device_type != VK_DEVICE_TYPE_CPU,
            BackendMode::Vendor(v) => {
                dev.device_type != VK_DEVICE_TYPE_CPU && v.matches_id(dev.vendor_id)
            }
            BackendMode::LavapipeOnly => dev.device_type == VK_DEVICE_TYPE_CPU,
        };
        if !eligible {
            continue;
        }
        let rank = device_type_rank(dev.device_type);
        if best.is_none_or(|(_, best_rank)| rank > best_rank) {
            best = Some((idx, rank));
        }
    }
    match best {
        Some((idx, _)) => Ok(idx),
        None => match mode {
            BackendMode::HardwareOnly => {
                Err("no non-CPU hardware Vulkan GPU available for HardwareOnly mode")
            }
            BackendMode::Vendor(_) => {
                Err("no matching non-CPU hardware Vulkan GPU available for requested vendor")
            }
            BackendMode::LavapipeOnly => Err("no CPU/Lavapipe Vulkan ICD available"),
            BackendMode::Auto => Err("no eligible Vulkan device found"),
        },
    }
}

/// Preferred memory allocation tiers ordered from fastest GPU-local access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryTier {
    /// Resizable BAR VRAM (`DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT`).
    RebarDeviceLocalHostVisible,
    /// Pure device-local VRAM requiring DMA staging (`DEVICE_LOCAL`).
    DeviceLocalStaged,
    /// Host-visible coherent fallback (UMA / Lavapipe).
    HostVisibleCoherent,
}

/// Selected Vulkan memory type index and tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySelection {
    pub index: u32,
    pub tier: MemoryTier,
    pub flags: u32,
}

/// Pick the best memory type index from `property_flags` subject to `type_bits`.
///
/// Preference order:
/// 1. `DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT` (ReBAR direct VRAM)
/// 2. `DEVICE_LOCAL` (pure VRAM + chunked DMA staging)
/// 3. `HOST_VISIBLE | HOST_COHERENT` (UMA / CPU fallback)
#[must_use]
pub fn select_memory_type(property_flags: &[u32], type_bits: u32) -> Option<MemorySelection> {
    const REBAR: u32 = VK_MEM_DEVICE_LOCAL | VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT;
    const HOST: u32 = VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT;

    let tiers = [
        (REBAR, MemoryTier::RebarDeviceLocalHostVisible),
        (VK_MEM_DEVICE_LOCAL, MemoryTier::DeviceLocalStaged),
        (HOST, MemoryTier::HostVisibleCoherent),
    ];
    let limit = property_flags.len().min(32);
    for (required, tier) in tiers {
        for (i, &flags) in property_flags.iter().enumerate().take(limit) {
            if (type_bits & (1u32 << i)) != 0 && (flags & required) == required {
                return Some(MemorySelection {
                    index: i as u32,
                    tier,
                    flags,
                });
            }
        }
    }
    None
}

/// Direction of a DMA staging transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDir {
    HtoD,
    DtoH,
    DtoD,
}

/// One bounded DMA staging slice covering `[offset, offset + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagingChunk {
    pub offset: u64,
    pub len: u64,
}

/// Return the number of staging chunks required for `total_len`.
pub fn staging_chunk_count(total_len: u64, max_chunk_bytes: u64) -> Result<u64, &'static str> {
    if max_chunk_bytes == 0 {
        return Err("staging chunk size must be non-zero");
    }
    if total_len == 0 {
        return Ok(0);
    }
    Ok(total_len.div_ceil(max_chunk_bytes))
}

/// Compute chunk `chunk_idx` covering a slice of `[0, total_len)` without overflow.
#[must_use]
pub fn staging_chunk_at(
    total_len: u64,
    max_chunk_bytes: u64,
    chunk_idx: u64,
) -> Option<StagingChunk> {
    if max_chunk_bytes == 0 || total_len == 0 {
        return None;
    }
    let offset = chunk_idx.checked_mul(max_chunk_bytes)?;
    if offset >= total_len {
        return None;
    }
    let remaining = total_len - offset;
    let len = remaining.min(max_chunk_bytes);
    Some(StagingChunk { offset, len })
}

/// Build the exact sequence of DMA staging chunks covering `[0, total_len)`.
pub fn plan_chunked_staging(
    total_len: u64,
    max_chunk_bytes: u64,
) -> Result<Vec<StagingChunk>, &'static str> {
    let count = staging_chunk_count(total_len, max_chunk_bytes)?;
    let cap = usize::try_from(count).map_err(|_| "staging chunk count overflows usize")?;
    let mut chunks = Vec::with_capacity(cap);
    for idx in 0..count {
        let Some(chunk) = staging_chunk_at(total_len, max_chunk_bytes, idx) else {
            return Err("staging chunk calculation overflow");
        };
        chunks.push(chunk);
    }
    Ok(chunks)
}

/// Discover compute queue family, preferring dedicated async compute
/// (`compute && !graphics && count > 0`), else shared compute, else `0`.
#[must_use]
pub fn choose_compute_queue_family(queue_flags: &[u32], queue_counts: &[u32]) -> (u32, bool) {
    let len = queue_flags.len().min(queue_counts.len());
    for i in 0..len {
        let f = queue_flags[i];
        if (f & VK_QUEUE_COMPUTE) != 0 && (f & VK_QUEUE_GRAPHICS) == 0 && queue_counts[i] > 0 {
            return (i as u32, true);
        }
    }
    for i in 0..len {
        if (queue_flags[i] & VK_QUEUE_COMPUTE) != 0 && queue_counts[i] > 0 {
            return (i as u32, false);
        }
    }
    (0, false)
}

/// Discover transfer queue family, preferring dedicated DMA transfer
/// (`transfer && !graphics && !compute`), else compute fallback.
#[must_use]
pub fn choose_transfer_queue_family(
    queue_flags: &[u32],
    queue_counts: &[u32],
    compute_fallback: u32,
) -> u32 {
    let len = queue_flags.len().min(queue_counts.len());
    for i in 0..len {
        let f = queue_flags[i];
        if (f & VK_QUEUE_TRANSFER) != 0
            && (f & VK_QUEUE_GRAPHICS) == 0
            && (f & VK_QUEUE_COMPUTE) == 0
            && queue_counts[i] > 0
        {
            return i as u32;
        }
    }
    compute_fallback
}

/// Negotiate Vulkan 1.3 when supported, gracefully downgrading to 1.2.
#[must_use]
pub const fn negotiate_vulkan_api_version(instance_version: u32) -> u32 {
    if instance_version >= VK_API_VERSION_1_3 {
        VK_API_VERSION_1_3
    } else if instance_version >= VK_API_VERSION_1_2 {
        VK_API_VERSION_1_2
    } else {
        instance_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_and_backend_mode_parsing() {
        assert_eq!(Vendor::from_pci_id(0x10DE), Vendor::Nvidia);
        assert_eq!(Vendor::from_pci_id(0x1002), Vendor::Amd);
        assert_eq!(Vendor::from_pci_id(0x8086), Vendor::Intel);
        assert_eq!(Vendor::from_pci_id(0x5143), Vendor::Qualcomm);
        assert_eq!(BackendMode::from_env_str(None), Ok(BackendMode::Auto));
        assert_eq!(
            BackendMode::from_env_str(Some("hardware-only")),
            Ok(BackendMode::HardwareOnly)
        );
        assert_eq!(
            BackendMode::from_env_str(Some("nvidia")),
            Ok(BackendMode::Vendor(Vendor::Nvidia))
        );
        assert_eq!(
            BackendMode::from_env_str(Some("radv")),
            Ok(BackendMode::Vendor(Vendor::Amd))
        );
        assert_eq!(
            BackendMode::from_env_str(Some("lavapipe")),
            Ok(BackendMode::LavapipeOnly)
        );
        assert!(BackendMode::from_env_str(Some("bogus")).is_err());
    }

    #[test]
    fn device_ranking_and_fail_closed_modes() {
        let cpu_only = [CandidateDevice {
            vendor_id: 0x10005,
            device_type: VK_DEVICE_TYPE_CPU,
        }];
        assert_eq!(select_device(&cpu_only, BackendMode::Auto), Ok(0));
        assert!(select_device(&cpu_only, BackendMode::HardwareOnly).is_err());
        assert!(select_device(&cpu_only, BackendMode::Vendor(Vendor::Nvidia)).is_err());
        assert_eq!(select_device(&cpu_only, BackendMode::LavapipeOnly), Ok(0));

        let multi = [
            CandidateDevice {
                vendor_id: 0x10005,
                device_type: VK_DEVICE_TYPE_CPU,
            },
            CandidateDevice {
                vendor_id: 0x1002,
                device_type: VK_DEVICE_TYPE_INTEGRATED_GPU,
            },
            CandidateDevice {
                vendor_id: 0x10DE,
                device_type: VK_DEVICE_TYPE_DISCRETE_GPU,
            },
        ];
        assert_eq!(select_device(&multi, BackendMode::Auto), Ok(2));
        assert_eq!(select_device(&multi, BackendMode::HardwareOnly), Ok(2));
        assert_eq!(
            select_device(&multi, BackendMode::Vendor(Vendor::Amd)),
            Ok(1)
        );
        assert!(select_device(&multi, BackendMode::Vendor(Vendor::Intel)).is_err());
    }

    #[test]
    fn memory_tier_priority_and_chunked_staging() {
        let flags = [
            VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT,
            VK_MEM_DEVICE_LOCAL,
            VK_MEM_DEVICE_LOCAL | VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT,
        ];
        let sel = select_memory_type(&flags, 0b111).expect("rebar selected");
        assert_eq!(sel.index, 2);
        assert_eq!(sel.tier, MemoryTier::RebarDeviceLocalHostVisible);

        let no_rebar = select_memory_type(&flags, 0b011).expect("device local selected");
        assert_eq!(no_rebar.index, 1);
        assert_eq!(no_rebar.tier, MemoryTier::DeviceLocalStaged);

        let host_only = select_memory_type(&flags, 0b001).expect("host fallback");
        assert_eq!(host_only.index, 0);
        assert_eq!(host_only.tier, MemoryTier::HostVisibleCoherent);

        assert_eq!(select_memory_type(&flags, 0), None);

        let chunks = plan_chunked_staging(10, 4).expect("chunks");
        assert_eq!(
            chunks,
            vec![
                StagingChunk { offset: 0, len: 4 },
                StagingChunk { offset: 4, len: 4 },
                StagingChunk { offset: 8, len: 2 },
            ]
        );
        assert!(plan_chunked_staging(10, 0).is_err());
        assert_eq!(plan_chunked_staging(0, 4).expect("empty"), vec![]);
    }

    #[test]
    fn queue_selection_and_api_negotiation() {
        let (qf, dedicated) = choose_compute_queue_family(
            &[
                VK_QUEUE_GRAPHICS | VK_QUEUE_COMPUTE,
                VK_QUEUE_COMPUTE | VK_QUEUE_TRANSFER,
            ],
            &[16, 8],
        );
        assert_eq!((qf, dedicated), (1, true));
        assert_eq!(
            choose_transfer_queue_family(
                &[
                    VK_QUEUE_GRAPHICS | VK_QUEUE_COMPUTE | VK_QUEUE_TRANSFER,
                    VK_QUEUE_TRANSFER,
                ],
                &[16, 2],
                0
            ),
            1
        );
        assert_eq!(
            negotiate_vulkan_api_version(VK_API_VERSION_1_3),
            VK_API_VERSION_1_3
        );
        assert_eq!(
            negotiate_vulkan_api_version(VK_API_VERSION_1_2),
            VK_API_VERSION_1_2
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_hardware_only_and_vendor_never_select_cpu() {
        let d0 = CandidateDevice {
            vendor_id: kani::any(),
            device_type: u32::from(kani::any::<u8>() % 5),
        };
        let d1 = CandidateDevice {
            vendor_id: kani::any(),
            device_type: u32::from(kani::any::<u8>() % 5),
        };
        let devs = [d0, d1];

        if let Ok(idx) = select_device(&devs, BackendMode::HardwareOnly) {
            assert!(idx < 2);
            assert_ne!(devs[idx].device_type, VK_DEVICE_TYPE_CPU);
        }
        let vendor = match kani::any::<u8>() % 4 {
            0 => Vendor::Nvidia,
            1 => Vendor::Amd,
            2 => Vendor::Intel,
            _ => Vendor::Qualcomm,
        };
        if let Ok(idx) = select_device(&devs, BackendMode::Vendor(vendor)) {
            assert!(idx < 2);
            assert_ne!(devs[idx].device_type, VK_DEVICE_TYPE_CPU);
            assert!(vendor.matches_id(devs[idx].vendor_id));
        }
    }

    #[kani::proof]
    fn kani_device_ranking_prefers_higher_tier() {
        let t0 = u32::from(kani::any::<u8>() % 5);
        let t1 = u32::from(kani::any::<u8>() % 5);
        let devs = [
            CandidateDevice {
                vendor_id: 0x10DE,
                device_type: t0,
            },
            CandidateDevice {
                vendor_id: 0x1002,
                device_type: t1,
            },
        ];
        let idx = select_device(&devs, BackendMode::Auto).expect("non-empty list");
        let chosen_rank = device_type_rank(devs[idx].device_type);
        assert!(chosen_rank >= device_type_rank(t0));
        assert!(chosen_rank >= device_type_rank(t1));
    }

    #[kani::proof]
    fn kani_memory_tier_preference_order() {
        let f0 = u32::from(kani::any::<u8>() & 0x7);
        let f1 = u32::from(kani::any::<u8>() & 0x7);
        let bits = u32::from(kani::any::<u8>() & 0x3);
        let flags = [f0, f1];
        let rebar = VK_MEM_DEVICE_LOCAL | VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT;
        let host = VK_MEM_HOST_VISIBLE | VK_MEM_HOST_COHERENT;

        if let Some(sel) = select_memory_type(&flags, bits) {
            let any_rebar = ((bits & 1) != 0 && (f0 & rebar) == rebar)
                || ((bits & 2) != 0 && (f1 & rebar) == rebar);
            let any_dev = ((bits & 1) != 0 && (f0 & VK_MEM_DEVICE_LOCAL) == VK_MEM_DEVICE_LOCAL)
                || ((bits & 2) != 0 && (f1 & VK_MEM_DEVICE_LOCAL) == VK_MEM_DEVICE_LOCAL);
            if any_rebar {
                assert_eq!(sel.tier, MemoryTier::RebarDeviceLocalHostVisible);
            } else if any_dev {
                assert_eq!(sel.tier, MemoryTier::DeviceLocalStaged);
            } else {
                assert_eq!(sel.tier, MemoryTier::HostVisibleCoherent);
                assert_eq!(sel.flags & host, host);
            }
        }
    }

    #[kani::proof]
    fn kani_chunked_staging_exact_cover_no_overflow() {
        let total_len = u64::from(kani::any::<u8>());
        let max_chunk = u64::from(kani::any::<u8>());
        let idx = u64::from(kani::any::<u8>());
        if max_chunk == 0 {
            assert!(staging_chunk_count(total_len, max_chunk).is_err());
            assert!(staging_chunk_at(total_len, max_chunk, 0).is_none());
            return;
        }
        let count = staging_chunk_count(total_len, max_chunk).expect("valid chunk size");
        if total_len == 0 {
            assert_eq!(count, 0);
            assert!(staging_chunk_at(total_len, max_chunk, 0).is_none());
            return;
        }
        if idx < count {
            let chunk = staging_chunk_at(total_len, max_chunk, idx).expect("in-range chunk");
            assert!(chunk.len > 0);
            assert!(chunk.len <= max_chunk);
            assert!(chunk.offset.checked_add(chunk.len).unwrap() <= total_len);
        } else {
            assert!(staging_chunk_at(total_len, max_chunk, idx).is_none());
        }
        let last = staging_chunk_at(total_len, max_chunk, count - 1).expect("last chunk");
        assert_eq!(last.offset + last.len, total_len);
        // Concrete overflow boundary checks near u64::MAX.
        assert_eq!(staging_chunk_at(u64::MAX, u64::MAX, 2), None);
        assert_eq!(staging_chunk_at(u64::MAX, 1024, u64::MAX), None);
    }

    #[kani::proof]
    fn kani_policy_non_vacuity_witnesses() {
        let cpu_only = [CandidateDevice {
            vendor_id: 0x10005,
            device_type: VK_DEVICE_TYPE_CPU,
        }];
        assert!(select_device(&cpu_only, BackendMode::HardwareOnly).is_err());
        assert!(select_device(&cpu_only, BackendMode::Vendor(Vendor::Nvidia)).is_err());
        assert_eq!(select_memory_type(&[7], 0), None);
    }
}
