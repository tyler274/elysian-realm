//! Pure-safe CUDA 11-13 ABI descriptor structures, launch-config validators,
//! and kernel argument layout metadata.
//!
//! Clean-room `MIT OR Apache-2.0` design inspired by `vosen/ZLUDA`'s
//! `cuda_types` frontend coverage (zero NVIDIA headers, zero C/C++, zero LLVM,
//! zero ROCm/HIP dependencies).

use crate::ptx::{MAX_SHARED_BYTES, PtxError, PtxParam};

/// Maximum threads allowed per block in CUDA 11-13 (`1024`).
pub const CUDA_MAX_THREADS_PER_BLOCK: u32 = 1024;
/// Maximum cluster dimension per axis in CUDA 12-13 Hopper/Blackwell (`16`).
pub const CUDA_MAX_CLUSTER_DIM: u32 = 16;
/// Maximum total CTAs in a thread-block cluster (`16`).
pub const CUDA_MAX_CLUSTER_SIZE: u32 = 16;
/// Maximum CUDA grid X dimension (`2^31 - 1`).
pub const CUDA_MAX_GRID_X: u32 = 0x7FFF_FFFF;
/// Maximum CUDA grid Y/Z dimension (`65535`).
pub const CUDA_MAX_GRID_YZ: u32 = 65_535;
/// Maximum packed kernel parameter buffer size (`32 KiB`, CUDA 12.1+).
pub const CUDA_MAX_PARAM_BUFFER_BYTES: u32 = 32 * 1024;
/// Minimum supported CUDA major version (`11`).
pub const CUDA_MIN_MAJOR_VERSION: u32 = 11;
/// Maximum supported CUDA major version (`13`).
pub const CUDA_MAX_MAJOR_VERSION: u32 = 13;

/// Supported CUDA major ABI generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CudaMajorVersion {
    /// CUDA 11.x ABI family.
    V11 = 11,
    /// CUDA 12.x ABI family.
    V12 = 12,
    /// CUDA 13.x ABI family.
    V13 = 13,
}

impl CudaMajorVersion {
    /// Classifies a numeric major version (`11`, `12`, or `13`).
    #[must_use]
    pub const fn from_major(major: u32) -> Option<Self> {
        match major {
            11 => Some(Self::V11),
            12 => Some(Self::V12),
            13 => Some(Self::V13),
            _ => None,
        }
    }

    /// Returns the numeric major version.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Packed CUDA toolkit/driver version descriptor (`major * 1000 + minor * 10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CudaVersionInfo {
    /// Major version (`11..=13`).
    pub major: u32,
    /// Minor version (`0..=99`).
    pub minor: u32,
}

impl CudaVersionInfo {
    /// Constructs a validated version descriptor.
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Option<Self> {
        if major < CUDA_MIN_MAJOR_VERSION || major > CUDA_MAX_MAJOR_VERSION || minor > 99 {
            return None;
        }
        Some(Self { major, minor })
    }

    /// Decodes a packed `CUDA_VERSION` integer (e.g. `12090` -> `12.9`).
    #[must_use]
    pub const fn from_packed(packed: u32) -> Option<Self> {
        if !packed.is_multiple_of(10) {
            return None;
        }
        let major = packed / 1000;
        let minor = (packed % 1000) / 10;
        Self::new(major, minor)
    }

    /// Encodes as packed `CUDA_VERSION` (`major * 1000 + minor * 10`).
    #[must_use]
    pub const fn to_packed(self) -> u32 {
        self.major * 1000 + self.minor * 10
    }

    /// Returns the major version family.
    #[must_use]
    pub const fn family(self) -> Option<CudaMajorVersion> {
        CudaMajorVersion::from_major(self.major)
    }

    /// Whether thread-block clusters (SM90+, CUDA 12.0+) are part of this ABI.
    #[must_use]
    pub const fn supports_clusters(self) -> bool {
        self.major >= 12
    }
}

/// CUDA 11-13 device attribute identifiers covering compute, tensor cores,
/// cooperative launch, and memory topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum CudaDeviceAttr {
    /// Maximum threads per block.
    MaxThreadsPerBlock = 1,
    /// Warp size (32).
    WarpSize = 10,
    /// Max shared memory per block (bytes).
    MaxSharedMemoryPerBlock = 8,
    /// Number of streaming multiprocessors.
    MultiprocessorCount = 16,
    /// Compute capability major version.
    ComputeCapabilityMajor = 75,
    /// Compute capability minor version.
    ComputeCapabilityMinor = 76,
    /// Whether cooperative grid launch is supported.
    CooperativeLaunch = 95,
    /// Opt-in max shared memory per block.
    MaxSharedMemoryPerBlockOptin = 97,
    /// Whether cluster launch is supported (CUDA 12.0+).
    ClusterLaunch = 120,
    /// Whether FP8 tensor-core instructions are supported (SM89+/CUDA 12.0+).
    Fp8Supported = 121,
}

/// CUDA 11-13 function attribute identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum CudaFunctionAttribute {
    /// Maximum threads per block.
    MaxThreadsPerBlock = 0,
    /// Static shared memory size in bytes.
    SharedSizeBytes = 1,
    /// Constant memory size in bytes.
    ConstSizeBytes = 2,
    /// Local memory size per thread in bytes.
    LocalSizeBytes = 3,
    /// Register count per thread.
    NumRegs = 4,
    /// PTX virtual architecture version (`major * 10 + minor`).
    PtxVersion = 5,
    /// Binary SM architecture version (`major * 10 + minor`).
    BinaryVersion = 6,
    /// Opt-in dynamic shared memory cap.
    MaxDynamicSharedSizeBytes = 8,
    /// Preferred cluster width (CUDA 12.0+).
    ClusterSizeMustBeSet = 11,
}

/// CUDA context creation flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CudaContextFlags {
    /// Raw flag bits.
    pub bits: u32,
}

impl CudaContextFlags {
    /// Automatic scheduling policy.
    pub const SCHED_AUTO: u32 = 0x00;
    /// Spin-wait synchronization.
    pub const SCHED_SPIN: u32 = 0x01;
    /// Yield-wait synchronization.
    pub const SCHED_YIELD: u32 = 0x02;
    /// Blocking synchronization.
    pub const SCHED_BLOCKING_SYNC: u32 = 0x04;
    /// Support mapped pinned host allocations.
    pub const MAP_HOST: u32 = 0x08;
    /// Keep local memory allocations on free.
    pub const LMEM_RESIZE_TO_MAX: u32 = 0x10;
    /// Valid bitmask covering documented context flags.
    pub const VALID_MASK: u32 = 0x1F;

    /// Returns `true` iff all set bits are recognized and scheduling mode bits
    /// are valid (`0..=4`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.bits & !Self::VALID_MASK) == 0 && (self.bits & 0x07) <= Self::SCHED_BLOCKING_SYNC
    }
}

/// CUDA 11-13 array/surface element format descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CudaArrayFormat {
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit integer.
    U16,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 8-bit integer.
    S8,
    /// Signed 16-bit integer.
    S16,
    /// Signed 32-bit integer.
    S32,
    /// IEEE-754 binary16 float.
    F16,
    /// Brain Float 16.
    BF16,
    /// IEEE-754 binary32 float.
    F32,
    /// FP8 E4M3FN.
    Fp8E4m3,
    /// FP8 E5M2.
    Fp8E5m2,
}

impl CudaArrayFormat {
    /// Element size in bytes per channel.
    #[must_use]
    pub const fn channel_bytes(self) -> u64 {
        match self {
            Self::U8 | Self::S8 | Self::Fp8E4m3 | Self::Fp8E5m2 => 1,
            Self::U16 | Self::S16 | Self::F16 | Self::BF16 => 2,
            Self::U32 | Self::S32 | Self::F32 => 4,
        }
    }
}

/// Validated 1D/2D/3D CUDA array or surface descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CudaSurfaceDesc {
    /// Channel element format.
    pub format: CudaArrayFormat,
    /// Number of channels (`1`, `2`, or `4`).
    pub num_channels: u32,
    /// Width in elements (must be `>= 1`).
    pub width: u64,
    /// Height in elements (`1` for 1D arrays).
    pub height: u64,
    /// Depth / array layers (`1` for 1D/2D arrays).
    pub depth: u64,
    /// Optional row pitch in bytes (`0` means tightly packed).
    pub pitch_bytes: u64,
}

impl CudaSurfaceDesc {
    /// Computes checked total allocation byte size, or `None` on invalid
    /// geometry/channels/pitch or arithmetic overflow.
    #[must_use]
    pub const fn total_bytes(&self) -> Option<u64> {
        if !matches!(self.num_channels, 1 | 2 | 4)
            || self.width == 0
            || self.height == 0
            || self.depth == 0
        {
            return None;
        }
        let Some(pixel_bytes) = self
            .format
            .channel_bytes()
            .checked_mul(self.num_channels as u64)
        else {
            return None;
        };
        let Some(min_row_bytes) = self.width.checked_mul(pixel_bytes) else {
            return None;
        };
        let row_bytes = if self.pitch_bytes == 0 {
            min_row_bytes
        } else if self.pitch_bytes < min_row_bytes {
            return None;
        } else {
            self.pitch_bytes
        };
        let Some(slice_bytes) = row_bytes.checked_mul(self.height) else {
            return None;
        };
        slice_bytes.checked_mul(self.depth)
    }

    /// Returns `true` iff geometry, channel count, pitch, and byte size are valid.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.total_bytes().is_some()
    }
}

/// Pure-safe CUDA 11-13 kernel launch configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CudaLaunchConfig {
    /// Grid dimensions in blocks `(gx, gy, gz)`.
    pub grid: [u32; 3],
    /// Block dimensions in threads `(bx, by, bz)`.
    pub block: [u32; 3],
    /// Dynamic shared memory allocation in bytes.
    pub shared_mem_bytes: u32,
    /// Optional CUDA 12-13 thread-block cluster dimensions `(cx, cy, cz)`.
    pub cluster_dim: Option<[u32; 3]>,
}

/// Pure bounds check for a [`CudaLaunchConfig`] (overflow-free, `const`).
#[must_use]
pub const fn is_valid_launch_config(cfg: &CudaLaunchConfig) -> bool {
    if cfg.grid[0] == 0
        || cfg.grid[0] > CUDA_MAX_GRID_X
        || cfg.grid[1] == 0
        || cfg.grid[1] > CUDA_MAX_GRID_YZ
        || cfg.grid[2] == 0
        || cfg.grid[2] > CUDA_MAX_GRID_YZ
    {
        return false;
    }
    if cfg.block[0] == 0 || cfg.block[1] == 0 || cfg.block[2] == 0 {
        return false;
    }
    let Some(bxy) = cfg.block[0].checked_mul(cfg.block[1]) else {
        return false;
    };
    let Some(threads) = bxy.checked_mul(cfg.block[2]) else {
        return false;
    };
    if threads == 0 || threads > CUDA_MAX_THREADS_PER_BLOCK {
        return false;
    }
    if cfg.shared_mem_bytes > MAX_SHARED_BYTES {
        return false;
    }
    if let Some(cluster) = cfg.cluster_dim {
        if cluster[0] == 0
            || cluster[1] == 0
            || cluster[2] == 0
            || cluster[0] > CUDA_MAX_CLUSTER_DIM
            || cluster[1] > CUDA_MAX_CLUSTER_DIM
            || cluster[2] > CUDA_MAX_CLUSTER_DIM
        {
            return false;
        }
        let Some(cxy) = cluster[0].checked_mul(cluster[1]) else {
            return false;
        };
        let Some(csize) = cxy.checked_mul(cluster[2]) else {
            return false;
        };
        if csize > CUDA_MAX_CLUSTER_SIZE {
            return false;
        }
        if !cfg.grid[0].is_multiple_of(cluster[0])
            || !cfg.grid[1].is_multiple_of(cluster[1])
            || !cfg.grid[2].is_multiple_of(cluster[2])
        {
            return false;
        }
    }
    true
}

/// Packed ABI layout summary for a kernel's `.param` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelArgLayout {
    /// Total packed parameter buffer size in bytes.
    pub total_bytes: u32,
    /// Number of parameters.
    pub param_count: usize,
    /// Bitmask marking parameters (indices `0..64`) annotated `.ptr`.
    pub explicit_ptr_mask: u64,
    /// Bitmask marking 64-bit parameters (indices `0..64`).
    pub wide_param_mask: u64,
}

/// Computes and validates the packed kernel argument layout for `params`.
pub fn compute_kernel_arg_layout(params: &[PtxParam]) -> Result<KernelArgLayout, PtxError> {
    if params.len() > crate::ptx::MAX_PARAMS {
        return Err(PtxError::LimitExceeded("kernel params"));
    }
    let mut total_bytes = 0u32;
    let mut explicit_ptr_mask = 0u64;
    let mut wide_param_mask = 0u64;
    for (idx, p) in params.iter().enumerate() {
        let end = p
            .byte_offset
            .checked_add(p.byte_size)
            .ok_or(PtxError::Overflow)?;
        if end > CUDA_MAX_PARAM_BUFFER_BYTES {
            return Err(PtxError::LimitExceeded("packed kernel parameter buffer"));
        }
        if end > total_bytes {
            total_bytes = end;
        }
        if idx < 64 {
            if p.is_explicit_ptr {
                explicit_ptr_mask |= 1u64 << idx;
            }
            if p.ty.is_64bit() {
                wide_param_mask |= 1u64 << idx;
            }
        }
    }
    Ok(KernelArgLayout {
        total_bytes,
        param_count: params.len(),
        explicit_ptr_mask,
        wide_param_mask,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptx::PtxType;

    #[test]
    fn version_roundtrip_and_families() {
        let v11 = CudaVersionInfo::from_packed(11080).expect("11.8");
        assert_eq!(v11.family(), Some(CudaMajorVersion::V11));
        assert!(!v11.supports_clusters());
        assert_eq!(v11.to_packed(), 11080);

        let v12 = CudaVersionInfo::from_packed(12090).expect("12.9");
        assert_eq!(v12.family(), Some(CudaMajorVersion::V12));
        assert!(v12.supports_clusters());

        let v13 = CudaVersionInfo::from_packed(13050).expect("13.5");
        assert_eq!(v13.family(), Some(CudaMajorVersion::V13));
        assert!(v13.supports_clusters());

        assert!(CudaVersionInfo::from_packed(10020).is_none());
        assert!(CudaVersionInfo::from_packed(14000).is_none());
        assert!(CudaVersionInfo::from_packed(12005).is_none());
    }

    #[test]
    fn launch_config_and_surface_bounds() {
        let ok = CudaLaunchConfig {
            grid: [16, 4, 1],
            block: [16, 16, 1],
            shared_mem_bytes: 4096,
            cluster_dim: Some([2, 2, 1]),
        };
        assert!(is_valid_launch_config(&ok));

        let bad_cluster = CudaLaunchConfig {
            grid: [15, 4, 1],
            ..ok
        };
        assert!(!is_valid_launch_config(&bad_cluster));

        let bad_threads = CudaLaunchConfig {
            block: [32, 33, 1],
            ..ok
        };
        assert!(!is_valid_launch_config(&bad_threads));

        let surf = CudaSurfaceDesc {
            format: CudaArrayFormat::Fp8E4m3,
            num_channels: 4,
            width: 128,
            height: 64,
            depth: 1,
            pitch_bytes: 0,
        };
        assert_eq!(surf.total_bytes(), Some(128 * 64 * 4));

        let bad_pitch = CudaSurfaceDesc {
            pitch_bytes: 16,
            ..surf
        };
        assert!(!bad_pitch.is_valid());
    }

    #[test]
    fn kernel_arg_layout_masks() {
        let params = vec![
            PtxParam {
                name: "out".to_owned(),
                ty: PtxType::U64,
                byte_offset: 0,
                byte_size: 8,
                is_array: false,
                is_explicit_ptr: true,
            },
            PtxParam {
                name: "n".to_owned(),
                ty: PtxType::U32,
                byte_offset: 8,
                byte_size: 4,
                is_array: false,
                is_explicit_ptr: false,
            },
        ];
        let layout = compute_kernel_arg_layout(&params).expect("layout");
        assert_eq!(layout.total_bytes, 12);
        assert_eq!(layout.param_count, 2);
        assert_eq!(layout.explicit_ptr_mask, 0b01);
        assert_eq!(layout.wide_param_mask, 0b01);
    }

    #[test]
    fn context_flags_validation() {
        assert!((CudaContextFlags { bits: 0 }).is_valid());
        assert!(
            (CudaContextFlags {
                bits: CudaContextFlags::SCHED_BLOCKING_SYNC | CudaContextFlags::MAP_HOST
            })
            .is_valid()
        );
        assert!(!(CudaContextFlags { bits: 0x07 }).is_valid());
        assert!(!(CudaContextFlags { bits: 0x80 }).is_valid());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_launch_config_threads_and_cluster_bounded() {
        let cfg = CudaLaunchConfig {
            grid: [kani::any(), kani::any(), kani::any()],
            block: [kani::any(), kani::any(), kani::any()],
            shared_mem_bytes: kani::any(),
            cluster_dim: if kani::any() {
                Some([kani::any(), kani::any(), kani::any()])
            } else {
                None
            },
        };
        if is_valid_launch_config(&cfg) {
            let t = (cfg.block[0] as u64) * (cfg.block[1] as u64) * (cfg.block[2] as u64);
            assert!(t >= 1 && t <= CUDA_MAX_THREADS_PER_BLOCK as u64);
            assert!(cfg.shared_mem_bytes <= MAX_SHARED_BYTES);
            if let Some(c) = cfg.cluster_dim {
                assert!(c[0] >= 1 && c[1] >= 1 && c[2] >= 1);
                assert!(cfg.grid[0] % c[0] == 0);
            }
        }
    }

    #[kani::proof]
    fn kani_version_packed_roundtrip() {
        let major: u32 = kani::any();
        let minor: u32 = kani::any();
        if let Some(v) = CudaVersionInfo::new(major, minor) {
            let packed = v.to_packed();
            let decoded = CudaVersionInfo::from_packed(packed);
            assert!(decoded == Some(v));
        }
    }

    #[kani::proof]
    fn kani_surface_total_bytes_overflow_free() {
        let surf = CudaSurfaceDesc {
            format: CudaArrayFormat::F32,
            num_channels: kani::any(),
            width: kani::any(),
            height: kani::any(),
            depth: kani::any(),
            pitch_bytes: kani::any(),
        };
        if let Some(total) = surf.total_bytes() {
            assert!(matches!(surf.num_channels, 1 | 2 | 4));
            assert!(total >= 4);
        }
    }
}
