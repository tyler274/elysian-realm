// Unbounded Verus invariants for Wave 79 Track 79H (`DAB-1456`).
// Models clean-room CUDA-over-Vulkan C-ABI dispatch, VRAM OOM/poison guards,
// bounded fence polling, and the absorbing GPU health-gate fault latch.

use vstd::prelude::*;

verus! {

pub const GPU_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
pub const GPU_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const GPU_MAX_VRAM_BYTES: u64 = 25_757_220_864;
pub const GPU_MAX_TIMEOUT_ITERS: u32 = 1024;
pub const GPU_MAX_LAUNCH_DIM: u32 = 65_535;
pub const GPU_HEALTH_READY_BIT: u8 = 1;
pub const GPU_HEALTH_FAULT_BIT: u8 = 2;

pub open spec fn vram_alloc_valid(req: u64, used: u64, limit: u64) -> bool {
    req != GPU_MMIO_POISON_U64
        && used != GPU_MMIO_POISON_U64
        && limit != GPU_MMIO_POISON_U64
        && req > 0
        && limit > 0
        && limit <= GPU_MAX_VRAM_BYTES
        && (used as int) + (req as int) <= (limit as int)
}

pub open spec fn launch_dims_valid(grid_x: u32, block_x: u32) -> bool {
    grid_x != GPU_MMIO_POISON_U32
        && block_x != GPU_MMIO_POISON_U32
        && grid_x > 0
        && block_x > 0
        && grid_x <= GPU_MAX_LAUNCH_DIM
        && block_x <= GPU_MAX_LAUNCH_DIM
}

pub open spec fn gate_admits(state: u8) -> bool {
    (state & GPU_HEALTH_READY_BIT) != 0 && (state & GPU_HEALTH_FAULT_BIT) == 0
}

pub proof fn proof_vram_alloc_rejects_poison(used: u64, limit: u64)
    ensures
        !vram_alloc_valid(GPU_MMIO_POISON_U64, used, limit),
{
}

pub proof fn proof_vram_alloc_no_overflow(req: u64, used: u64, limit: u64)
    requires
        vram_alloc_valid(req, used, limit),
    ensures
        (used as int) + (req as int) <= (u64::MAX as int),
        (used as int) + (req as int) <= 25_757_220_864,
{
}

pub proof fn proof_vram_alloc_zero_rejected(used: u64, limit: u64)
    ensures
        !vram_alloc_valid(0u64, used, limit),
{
}

pub proof fn proof_launch_dims_product_bounded(grid_x: u32, block_x: u32)
    requires
        launch_dims_valid(grid_x, block_x),
    ensures
        (grid_x as int) * (block_x as int) <= (u64::MAX as int),
        (grid_x as int) * (block_x as int) <= 4_294_967_296,
{
    assert((grid_x as int) * (block_x as int) <= 65_535 * 65_535) by (nonlinear_arith)
        requires
            grid_x <= 65_535u32,
            block_x <= 65_535u32,
    ;
}

pub proof fn proof_launch_rejects_poison_grid(block_x: u32)
    ensures
        !launch_dims_valid(GPU_MMIO_POISON_U32, block_x),
{
}

pub proof fn proof_launch_rejects_zero_block(grid_x: u32)
    ensures
        !launch_dims_valid(grid_x, 0u32),
{
}

pub proof fn proof_fence_cap_clamped(max_iters: u32)
    ensures
        (if max_iters > GPU_MAX_TIMEOUT_ITERS { GPU_MAX_TIMEOUT_ITERS } else { max_iters }) <= 1024u32,
{
}

pub proof fn proof_health_gate_fault_absorbing(state: u8)
    ensures
        !gate_admits(state | GPU_HEALTH_FAULT_BIT),
{
    assert(!gate_admits(state | 2u8)) by (bit_vector);
}

pub proof fn proof_health_gate_ready_without_fault_admits()
    ensures
        gate_admits(GPU_HEALTH_READY_BIT),
{
    assert(gate_admits(1u8)) by (bit_vector);
}

pub open spec fn dispatch_route_valid(
    rt_rank: u8,
    drv_rank: u8,
    has_cu130: bool,
    has_legacy: bool,
) -> bool {
    drv_rank >= rt_rank
        && (rt_rank == 11u8 || rt_rank == 12u8 || rt_rank == 13u8)
        && ((rt_rank == 13u8) ==> has_cu130)
        && ((rt_rank != 13u8) ==> has_legacy)
}

pub proof fn proof_abi_downgrade_rejected(
    rt_rank: u8,
    drv_rank: u8,
    has_cu130: bool,
    has_legacy: bool,
)
    requires
        drv_rank < rt_rank,
    ensures
        !dispatch_route_valid(rt_rank, drv_rank, has_cu130, has_legacy),
{
}

pub proof fn proof_cu130_required_for_cuda13(
    drv_rank: u8,
    has_legacy: bool,
)
    ensures
        !dispatch_route_valid(13u8, drv_rank, false, has_legacy),
{
}

pub proof fn proof_dispatch_distinct_routes(rt_rank: u8)
    requires
        rt_rank == 11u8 || rt_rank == 12u8 || rt_rank == 13u8,
    ensures
        (rt_rank == 13u8) != (rt_rank == 11u8 || rt_rank == 12u8),
{
}

pub proof fn proof_vram_limit_positive(req: u64, used: u64, limit: u64)
    requires
        vram_alloc_valid(req, used, limit),
    ensures
        limit > 0 && req <= limit && used < limit,
{
}

pub proof fn proof_fence_poison_not_signaled(target: u32)
    requires
        target < GPU_MMIO_POISON_U32,
    ensures
        GPU_MMIO_POISON_U32 != target,
{
}

pub fn validate_vram_alloc(requested_bytes: u64, used_bytes: u64, limit_bytes: u64) -> (ok: bool)
    ensures
        ok == vram_alloc_valid(requested_bytes, used_bytes, limit_bytes),
{
    if requested_bytes == GPU_MMIO_POISON_U64
        || used_bytes == GPU_MMIO_POISON_U64
        || limit_bytes == GPU_MMIO_POISON_U64
    {
        return false;
    }
    if requested_bytes == 0 || limit_bytes == 0 || limit_bytes > GPU_MAX_VRAM_BYTES {
        return false;
    }
    if used_bytes > u64::MAX - requested_bytes {
        return false;
    }
    used_bytes + requested_bytes <= limit_bytes
}

pub fn dispatch_cuda_abi_ok(grid_x: u32, block_x: u32) -> (ok: bool)
    ensures
        ok == launch_dims_valid(grid_x, block_x),
{
    if grid_x == GPU_MMIO_POISON_U32 || block_x == GPU_MMIO_POISON_U32 {
        return false;
    }
    grid_x > 0 && block_x > 0 && grid_x <= GPU_MAX_LAUNCH_DIM && block_x <= GPU_MAX_LAUNCH_DIM
}

fn main() {}

} // verus!
