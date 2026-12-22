//! Official `NVIDIA/cuda-rust` dual-track compatibility layer backed by
//! `elysian-cuda-vk-core` PTX-to-SPIR-V 1.5 lowering.
//!
//! - **SIMT track (`cuda_oxide`):** `DisjointSliceDesc` buffer ABI enforcing
//!   pairwise non-overlapping mutable regions with checked byte arithmetic,
//!   paired with PTX-to-SPIR-V 1.5 lowering.
//! - **Tile track (`cuTile` / `cutile-rs`):** pure-safe tile-IR /
//!   cooperative-matrix descriptor (`TileKernelDesc`) lowered to shared-memory
//!   tiled PTX 8.0 and compiled to CFG-validated SPIR-V 1.5 (`sgemm_tiled` and
//!   online-softmax flash-attention tile kernels).

use elysian_cuda_vk_core::ptx::parse_ptx;
use elysian_cuda_vk_core::spirv::{
    CompileOptions, CompiledKernel, MAX_PUSH_CONSTANT_BYTES, compile_entry,
};

use crate::ml_kernels::{ML_KERNELS_PTX, ROW_BLOCK_THREADS};

/// Maximum per-workgroup shared memory budget guaranteed by Vulkan 1.2/1.3 (48 KiB).
pub const MAX_TILE_SHARED_BYTES: u32 = 48 * 1024;
/// Maximum supported cooperative tile head dimension for flash attention.
pub const MAX_FLASH_HEAD_DIM: u32 = 64;

/// Errors returned by `cuda-oxide` and `cuTile` validation and lowering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CudaRustError {
    /// Zero or zero-sized buffer/tile parameter.
    InvalidDimension,
    /// Address or byte-size calculation overflowed `u64`.
    AddressOverflow,
    /// Two buffer slices overlap when at least one is mutable.
    AliasedMutableSlice,
    /// Shared memory required by the tile descriptor exceeds `MAX_TILE_SHARED_BYTES`.
    SharedMemoryExceeded,
    /// Push constant block exceeds `MAX_PUSH_CONSTANT_BYTES`.
    PushConstantExceeded,
    /// PTX parsing failed.
    PtxParseFailed(String),
    /// SPIR-V 1.5 compilation or CFG validation failed.
    SpirvCompileFailed(String),
}

/// `cuda-oxide`-compatible buffer slice descriptor for safe SIMT launches.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisjointSliceDesc {
    /// Device virtual base pointer (`CUdeviceptr`).
    pub base_ptr: u64,
    /// Element count.
    pub len: u64,
    /// Element byte size (`> 0`).
    pub elem_size: u64,
    /// Non-zero if the kernel mutates this slice.
    pub mutable: bool,
}

impl DisjointSliceDesc {
    /// Returns `(start, end_exclusive)` in device bytes, rejecting overflow.
    pub const fn byte_range(&self) -> Result<(u64, u64), CudaRustError> {
        if self.elem_size == 0 {
            return Err(CudaRustError::InvalidDimension);
        }
        let Some(bytes) = self.len.checked_mul(self.elem_size) else {
            return Err(CudaRustError::AddressOverflow);
        };
        let Some(end) = self.base_ptr.checked_add(bytes) else {
            return Err(CudaRustError::AddressOverflow);
        };
        Ok((self.base_ptr, end))
    }

    /// Returns `true` if two non-empty byte ranges overlap.
    pub fn overlaps(&self, other: &Self) -> Result<bool, CudaRustError> {
        let (a_start, a_end) = self.byte_range()?;
        let (b_start, b_end) = other.byte_range()?;
        if a_start == a_end || b_start == b_end {
            return Ok(false);
        }
        Ok(a_start < b_end && b_start < a_end)
    }
}

/// Validates Rust aliasing invariants across all `DisjointSliceDesc` parameters.
///
/// Two read-only slices may alias; any overlap involving a mutable slice is
/// rejected before dispatching to Vulkan compute.
pub fn validate_disjoint_slices(slices: &[DisjointSliceDesc]) -> Result<(), CudaRustError> {
    let mut i = 0;
    while i < slices.len() {
        let _ = slices[i].byte_range()?;
        let mut j = i + 1;
        while j < slices.len() {
            if (slices[i].mutable || slices[j].mutable) && slices[i].overlaps(&slices[j])? {
                return Err(CudaRustError::AliasedMutableSlice);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Compiles a `cuda-oxide` SIMT kernel entry from PTX text to SPIR-V 1.5.
pub fn compile_cuda_oxide_ptx(
    ptx_src: &str,
    entry_name: &str,
    local_size: [u32; 3],
) -> Result<CompiledKernel, CudaRustError> {
    if local_size.contains(&0) {
        return Err(CudaRustError::InvalidDimension);
    }
    let module = parse_ptx(ptx_src).map_err(|e| CudaRustError::PtxParseFailed(format!("{e:?}")))?;
    compile_entry(
        &module,
        entry_name,
        CompileOptions {
            local_size,
            dynamic_shared_bytes: 0,
        },
    )
    .map_err(|e| CudaRustError::SpirvCompileFailed(format!("{e:?}")))
}

/// Element datatype for `cuTile` / `cutile-rs` descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TileDtype {
    /// 32-bit IEEE-754 floating point.
    F32,
}

impl TileDtype {
    /// Size in bytes of a single scalar element.
    pub const fn byte_size(self) -> u32 {
        match self {
            Self::F32 => 4,
        }
    }
}

/// Supported cooperative tile operations lowered by the `cuTile` bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TileOp {
    /// Tiled matrix multiplication `C = alpha * (A @ B) + beta * C`.
    Gemm,
    /// Online-softmax tiled flash attention `softmax(Q @ K^T * scale) @ V`.
    FlashAttention,
}

/// Cooperative tile shape `[M, N, K]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileShape {
    /// Tile rows (`M`).
    pub m: u32,
    /// Tile columns (`N`).
    pub n: u32,
    /// Tile contraction depth (`K`).
    pub k: u32,
}

/// Pure-safe `cuTile` / `cutile-rs` tile-IR kernel descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileKernelDesc {
    /// Tile operation kind.
    pub op: TileOp,
    /// Scalar element type.
    pub dtype: TileDtype,
    /// Cooperative tile dimensions.
    pub tile: TileShape,
    /// Push constant parameter byte count required by the lowered ABI.
    pub push_constant_bytes: u32,
}

impl TileKernelDesc {
    /// Standard `8x8x8` FP32 tiled GEMM descriptor compatible with Vulkan 1.2/1.3.
    pub const fn gemm_8x8_f32() -> Self {
        Self {
            op: TileOp::Gemm,
            dtype: TileDtype::F32,
            tile: TileShape { m: 8, n: 8, k: 8 },
            // 3 ptrs (24B) + M,N,K,alpha,beta (20B) = 44B
            push_constant_bytes: 44,
        }
    }

    /// Standard FP32 flash-attention tile descriptor (`head_dim <= 64`).
    pub const fn flash_attention_f32(head_dim: u32) -> Self {
        Self {
            op: TileOp::FlashAttention,
            dtype: TileDtype::F32,
            tile: TileShape {
                m: 1,
                n: head_dim,
                k: head_dim,
            },
            // 4 ptrs (32B) + seq_len,head_dim,scale,causal (16B) = 48B
            push_constant_bytes: 48,
        }
    }

    /// Computes required workgroup shared memory in bytes with overflow checking.
    pub const fn required_shared_bytes(&self) -> Result<u32, CudaRustError> {
        let elem = self.dtype.byte_size();
        match self.op {
            TileOp::Gemm => {
                let Some(a_elems) = self.tile.m.checked_mul(self.tile.k) else {
                    return Err(CudaRustError::AddressOverflow);
                };
                let Some(b_elems) = self.tile.k.checked_mul(self.tile.n) else {
                    return Err(CudaRustError::AddressOverflow);
                };
                let Some(total_elems) = a_elems.checked_add(b_elems) else {
                    return Err(CudaRustError::AddressOverflow);
                };
                match total_elems.checked_mul(elem) {
                    Some(v) => Ok(v),
                    None => Err(CudaRustError::AddressOverflow),
                }
            }
            TileOp::FlashAttention => {
                let Some(v) = ROW_BLOCK_THREADS.checked_mul(elem) else {
                    return Err(CudaRustError::AddressOverflow);
                };
                Ok(v)
            }
        }
    }
}

/// Validates a `TileKernelDesc` against Vulkan compute workgroup and push-constant limits.
pub fn validate_tile_desc(desc: &TileKernelDesc) -> Result<u32, CudaRustError> {
    if desc.tile.m == 0 || desc.tile.n == 0 || desc.tile.k == 0 {
        return Err(CudaRustError::InvalidDimension);
    }
    if desc.push_constant_bytes > MAX_PUSH_CONSTANT_BYTES {
        return Err(CudaRustError::PushConstantExceeded);
    }
    match desc.op {
        TileOp::Gemm => {
            if desc.tile.m != 8 || desc.tile.n != 8 || desc.tile.k != 8 {
                return Err(CudaRustError::InvalidDimension);
            }
        }
        TileOp::FlashAttention => {
            if desc.tile.n > MAX_FLASH_HEAD_DIM || desc.tile.k > MAX_FLASH_HEAD_DIM {
                return Err(CudaRustError::InvalidDimension);
            }
        }
    }
    let shared = desc.required_shared_bytes()?;
    if shared > MAX_TILE_SHARED_BYTES {
        return Err(CudaRustError::SharedMemoryExceeded);
    }
    Ok(shared)
}

/// Lowers a validated `cuTile` descriptor to PTX 8.0 and returns `(entry_name, ptx_source, local_size)`.
pub fn lower_tile_to_ptx(
    desc: &TileKernelDesc,
) -> Result<(&'static str, String, [u32; 3]), CudaRustError> {
    let _shared = validate_tile_desc(desc)?;
    match desc.op {
        TileOp::Gemm => {
            let ptx = ML_KERNELS_PTX.replace("sgemm_tiled(", "cutile_gemm_f32(");
            Ok(("cutile_gemm_f32", ptx, [desc.tile.n, desc.tile.m, 1]))
        }
        TileOp::FlashAttention => {
            let ptx = ML_KERNELS_PTX.replace("sdpa_attention_f32(", "cutile_flash_attn_f32(");
            Ok(("cutile_flash_attn_f32", ptx, [ROW_BLOCK_THREADS, 1, 1]))
        }
    }
}

/// Lowers a `cuTile` descriptor through PTX 8.0 into a CFG-validated SPIR-V 1.5 compute shader.
pub fn compile_tile_to_spirv(desc: &TileKernelDesc) -> Result<CompiledKernel, CudaRustError> {
    let (entry_name, ptx, local_size) = lower_tile_to_ptx(desc)?;
    compile_cuda_oxide_ptx(&ptx, entry_name, local_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disjoint_slices_allow_shared_reads_and_reject_mut_overlap() {
        let a = DisjointSliceDesc {
            base_ptr: 0x1000,
            len: 64,
            elem_size: 4,
            mutable: false,
        };
        let b = DisjointSliceDesc {
            base_ptr: 0x1080,
            len: 64,
            elem_size: 4,
            mutable: false,
        };
        let c_mut_overlap = DisjointSliceDesc {
            base_ptr: 0x1080,
            len: 64,
            elem_size: 4,
            mutable: true,
        };
        let c_mut_disjoint = DisjointSliceDesc {
            base_ptr: 0x2000,
            len: 64,
            elem_size: 4,
            mutable: true,
        };
        assert_eq!(validate_disjoint_slices(&[a, b]), Ok(()));
        assert_eq!(validate_disjoint_slices(&[a, c_mut_disjoint]), Ok(()));
        assert_eq!(
            validate_disjoint_slices(&[a, c_mut_overlap]),
            Err(CudaRustError::AliasedMutableSlice)
        );
        let overflow = DisjointSliceDesc {
            base_ptr: u64::MAX - 4,
            len: 4,
            elem_size: 4,
            mutable: true,
        };
        assert_eq!(
            validate_disjoint_slices(&[overflow]),
            Err(CudaRustError::AddressOverflow)
        );
    }

    #[test]
    fn tile_desc_validation_rejects_invalid_and_oversized() {
        let mut bad = TileKernelDesc::gemm_8x8_f32();
        bad.tile.m = 0;
        assert_eq!(
            validate_tile_desc(&bad),
            Err(CudaRustError::InvalidDimension)
        );

        let mut bad_pc = TileKernelDesc::gemm_8x8_f32();
        bad_pc.push_constant_bytes = MAX_PUSH_CONSTANT_BYTES + 4;
        assert_eq!(
            validate_tile_desc(&bad_pc),
            Err(CudaRustError::PushConstantExceeded)
        );

        assert_eq!(validate_tile_desc(&TileKernelDesc::gemm_8x8_f32()), Ok(512));
        assert_eq!(
            validate_tile_desc(&TileKernelDesc::flash_attention_f32(32)),
            Ok(256)
        );
    }
}
