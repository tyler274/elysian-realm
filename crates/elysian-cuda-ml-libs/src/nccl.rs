//! Clean-room `libnccl` collective dispatch contracts, Vulkan subgroup-reduction
//! planning, and deterministic single-node CPU reference evaluators (`DAB-1607`).
//!
//! Zero proprietary NVIDIA headers or closed binaries are included. Live
//! multi-GPU NVLink/InfiniBand RDMA execution remains honestly marked
//! `[hardware-blocked: DAB-638]`.

use crate::MlLibError;
use crate::vk_shaders::{ExecutionTarget, div_ceil_workgroups};

/// Maximum communicator rank count accepted by clean-room validation.
pub const NCCL_MAX_RANKS: usize = 64;

/// Maximum element count per collective invocation.
pub const NCCL_MAX_ELEMENTS: usize = 1_048_576;

/// Default reported `libnccl` semantic API version (`2.21.5`).
pub const NCCL_API_VERSION: u32 = 22105;

/// Canonical Linux SONAME for `libnccl`.
pub const NCCL_SONAME: &str = "libnccl.so.2";

/// Canonical `libnccl` exported ABI entry points.
pub const NCCL_EXPORTS: &[&str] = &[
    "ncclGetVersion",
    "ncclGetUniqueId",
    "ncclCommInitRank",
    "ncclCommDestroy",
    "ncclCommCount",
    "ncclCommUserRank",
    "ncclGroupStart",
    "ncclGroupEnd",
    "ncclAllReduce",
    "ncclAllGather",
    "ncclBroadcast",
    "ncclReduceScatter",
    "ncclReduce",
];

/// Supported scalar element types for clean-room NCCL collectives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NcclDataType {
    /// IEEE 754 binary32.
    Float32,
    /// IEEE 754 binary64.
    Float64,
    /// Signed 32-bit integer.
    Int32,
    /// Unsigned 32-bit integer.
    Uint32,
    /// Signed 64-bit integer.
    Int64,
}

/// Supported reduction operators for collective operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NcclReduceOp {
    /// Elementwise sum.
    Sum,
    /// Elementwise product.
    Prod,
    /// Elementwise minimum.
    Min,
    /// Elementwise maximum.
    Max,
    /// Elementwise arithmetic mean (`sum / num_ranks`).
    Avg,
}

/// Supported collective operation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NcclCollectiveKind {
    /// All-to-all reduction leaving full output on every rank.
    AllReduce,
    /// Concatenation of all ranks' buffers onto every rank.
    AllGather,
    /// Copy from `root` rank to every rank.
    Broadcast,
    /// Reduction partitioned evenly across ranks.
    ReduceScatter,
    /// Reduction deposited only on `root`.
    Reduce,
}

/// Validated descriptor for a collective operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NcclCommDesc {
    /// Number of participating ranks (`1..=NCCL_MAX_RANKS`).
    pub num_ranks: usize,
    /// Per-rank input element count (`1..=NCCL_MAX_ELEMENTS`).
    pub count: usize,
    /// Root rank index for `Broadcast` / `Reduce` (`< num_ranks`).
    pub root: usize,
    /// Scalar element type.
    pub dtype: NcclDataType,
    /// Reduction operator (used by reducing collectives).
    pub op: NcclReduceOp,
    /// Collective operation kind.
    pub kind: NcclCollectiveKind,
}

/// Vulkan-or-CPU dispatch plan for a single-node NCCL collective fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NcclVkDispatchPlan {
    /// Collective kind being dispatched.
    pub kind: NcclCollectiveKind,
    /// Selected execution target (Vulkan subgroup compute or CPU fallback).
    pub target: ExecutionTarget,
    /// Workgroup launch grid `(gx, gy, gz)`.
    pub workgroups: [u32; 3],
    /// Number of ring/tree collective steps (`>= 1`).
    pub stages: u32,
}

/// Pure scalar bounds check matching the Verus and Kani models.
#[must_use]
pub const fn validate_nccl_bounds(num_ranks: usize, count: usize, root: usize) -> bool {
    num_ranks > 0
        && num_ranks <= NCCL_MAX_RANKS
        && count > 0
        && count <= NCCL_MAX_ELEMENTS
        && root < num_ranks
}

/// Validates an [`NcclCommDesc`] fail-closed.
pub fn validate_nccl_desc(desc: &NcclCommDesc) -> Result<(), MlLibError> {
    if !validate_nccl_bounds(desc.num_ranks, desc.count, desc.root) {
        return Err(MlLibError::InvalidDimension {
            reason: "NCCL ranks, element count, or root out of bounds",
        });
    }
    if matches!(desc.kind, NcclCollectiveKind::ReduceScatter)
        && !desc.count.is_multiple_of(desc.num_ranks)
    {
        return Err(MlLibError::InvalidDimension {
            reason: "ReduceScatter count must be divisible by num_ranks",
        });
    }
    let _total = desc
        .num_ranks
        .checked_mul(desc.count)
        .ok_or(MlLibError::Overflow {
            reason: "NCCL total elements overflow usize",
        })?;
    Ok(())
}

/// Plans a Vulkan subgroup-reduction or deterministic CPU fallback dispatch.
pub fn plan_nccl_vk_dispatch(
    desc: &NcclCommDesc,
    vulkan_available: bool,
) -> Result<NcclVkDispatchPlan, MlLibError> {
    validate_nccl_desc(desc)?;
    let target = if vulkan_available {
        ExecutionTarget::VulkanSpirv
    } else {
        ExecutionTarget::CpuFallback {
            reason: "hardware-blocked: no live Vulkan 1.3 ICD",
        }
    };
    let elems = u32::try_from(desc.count).map_err(|_| MlLibError::Overflow {
        reason: "NCCL element count exceeds u32 dispatch grid",
    })?;
    let gx = div_ceil_workgroups(elems, 64);
    let stages = match desc.kind {
        NcclCollectiveKind::AllReduce => {
            (desc.num_ranks.saturating_sub(1).saturating_mul(2)) as u32
        }
        NcclCollectiveKind::AllGather | NcclCollectiveKind::ReduceScatter => {
            desc.num_ranks.saturating_sub(1) as u32
        }
        NcclCollectiveKind::Broadcast | NcclCollectiveKind::Reduce => 1,
    }
    .max(1);
    Ok(NcclVkDispatchPlan {
        kind: desc.kind,
        target,
        workgroups: [gx, 1, 1],
        stages,
    })
}

fn check_rank_slices(ranks: &[&[f32]]) -> Result<usize, MlLibError> {
    if ranks.is_empty() || ranks.len() > NCCL_MAX_RANKS {
        return Err(MlLibError::InvalidDimension {
            reason: "NCCL rank slice count out of bounds",
        });
    }
    let count = ranks[0].len();
    if count == 0 || count > NCCL_MAX_ELEMENTS {
        return Err(MlLibError::InvalidDimension {
            reason: "NCCL per-rank element count out of bounds",
        });
    }
    for r in ranks.iter().skip(1) {
        if r.len() != count {
            return Err(MlLibError::BufferLengthMismatch {
                actual: r.len(),
                expected: count,
            });
        }
    }
    Ok(count)
}

fn reduce_f32_elem(ranks: &[&[f32]], idx: usize, op: NcclReduceOp) -> f32 {
    match op {
        NcclReduceOp::Sum => {
            let mut acc = 0.0f32;
            for r in ranks {
                acc += r[idx];
            }
            acc
        }
        NcclReduceOp::Prod => {
            let mut acc = 1.0f32;
            for r in ranks {
                acc *= r[idx];
            }
            acc
        }
        NcclReduceOp::Min => {
            let mut acc = ranks[0][idx];
            for r in ranks.iter().skip(1) {
                if r[idx] < acc {
                    acc = r[idx];
                }
            }
            acc
        }
        NcclReduceOp::Max => {
            let mut acc = ranks[0][idx];
            for r in ranks.iter().skip(1) {
                if r[idx] > acc {
                    acc = r[idx];
                }
            }
            acc
        }
        NcclReduceOp::Avg => {
            let mut acc = 0.0f32;
            for r in ranks {
                acc += r[idx];
            }
            acc / (ranks.len() as f32)
        }
    }
}

/// Deterministic CPU reference evaluator for `ncclAllReduce` (`f32`).
pub fn nccl_allreduce_f32_ref(ranks: &[&[f32]], op: NcclReduceOp) -> Result<Vec<f32>, MlLibError> {
    let count = check_rank_slices(ranks)?;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        out.push(reduce_f32_elem(ranks, idx, op));
    }
    Ok(out)
}

/// Deterministic CPU reference evaluator for `ncclReduce` (`f32`).
pub fn nccl_reduce_f32_ref(
    ranks: &[&[f32]],
    root: usize,
    op: NcclReduceOp,
) -> Result<Vec<f32>, MlLibError> {
    let _count = check_rank_slices(ranks)?;
    if root >= ranks.len() {
        return Err(MlLibError::InvalidDimension {
            reason: "NCCL reduce root out of bounds",
        });
    }
    nccl_allreduce_f32_ref(ranks, op)
}

/// Deterministic CPU reference evaluator for `ncclAllGather` (`f32`).
pub fn nccl_allgather_f32_ref(ranks: &[&[f32]]) -> Result<Vec<f32>, MlLibError> {
    let count = check_rank_slices(ranks)?;
    let total = ranks.len().checked_mul(count).ok_or(MlLibError::Overflow {
        reason: "AllGather total output size overflow",
    })?;
    let mut out = Vec::with_capacity(total);
    for r in ranks {
        out.extend_from_slice(r);
    }
    Ok(out)
}

/// Deterministic CPU reference evaluator for `ncclBroadcast` (`f32`).
pub fn nccl_broadcast_f32_ref(ranks: &[&[f32]], root: usize) -> Result<Vec<f32>, MlLibError> {
    let _count = check_rank_slices(ranks)?;
    if root >= ranks.len() {
        return Err(MlLibError::InvalidDimension {
            reason: "NCCL broadcast root out of bounds",
        });
    }
    Ok(ranks[root].to_vec())
}

/// Deterministic CPU reference evaluator for `ncclReduceScatter` (`f32`).
///
/// Returns a flat vector of length `count` where chunk `r` holds the reduced
/// slice assigned to rank `r`.
pub fn nccl_reduce_scatter_f32_ref(
    ranks: &[&[f32]],
    op: NcclReduceOp,
) -> Result<Vec<f32>, MlLibError> {
    let count = check_rank_slices(ranks)?;
    if !count.is_multiple_of(ranks.len()) {
        return Err(MlLibError::InvalidDimension {
            reason: "ReduceScatter count must be divisible by num_ranks",
        });
    }
    nccl_allreduce_f32_ref(ranks, op)
}
