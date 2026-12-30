// Verus proofs for Elysian Realm CUDA-on-Vulkan C ABI invariants (DAB-785).
// Run directly via scripts/run-verus.sh formal/verus/cuda_vk_abi_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const MAX_CTX_STACK_DEPTH: int = 64;
pub spec const CUDA_DEVICE_PROP_OFF_UUID: int = 256;
pub spec const CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM: int = 288;
pub spec const CUDA_DEVICE_PROP_OFF_SHARED_MEM_PER_BLOCK: int = 296;
pub spec const CUDA_DEVICE_PROP_OFF_REGS_PER_BLOCK: int = 304;
pub spec const CUDA_DEVICE_PROP_OFF_WARP_SIZE: int = 308;
pub spec const CUDA_DEVICE_PROP_OFF_MEM_PITCH: int = 312;
pub spec const CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK: int = 320;
pub spec const CUDA_DEVICE_PROP_OFF_MAX_THREADS_DIM: int = 324;
pub spec const CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE: int = 336;
pub spec const CUDA_DEVICE_PROP_SAFE_PREFIX_BYTES: int = 348;

pub open spec fn ctx_stack_inv(depth: int) -> bool {
    0 <= depth && depth <= MAX_CTX_STACK_DEPTH
}

pub open spec fn ctx_stack_push(depth: int) -> int {
    if depth < MAX_CTX_STACK_DEPTH { depth + 1 } else { depth }
}

pub open spec fn ctx_stack_pop(depth: int) -> int {
    if depth > 0 { depth - 1 } else { 0 }
}

pub proof fn lemma_ctx_stack_bounds_preserved(depth: int)
    requires
        ctx_stack_inv(depth),
    ensures
        ctx_stack_inv(ctx_stack_push(depth)),
        ctx_stack_inv(ctx_stack_pop(depth)),
{
}

pub proof fn lemma_ctx_stack_push_pop_identity(depth: int)
    requires
        0 <= depth && depth < MAX_CTX_STACK_DEPTH,
    ensures
        ctx_stack_pop(ctx_stack_push(depth)) == depth,
{
}

pub proof fn lemma_cuda_device_prop_prefix_monotonic()
    ensures
        0 < CUDA_DEVICE_PROP_OFF_UUID,
        CUDA_DEVICE_PROP_OFF_UUID + 16 <= CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM,
        CUDA_DEVICE_PROP_OFF_TOTAL_GLOBAL_MEM + 8 <= CUDA_DEVICE_PROP_OFF_SHARED_MEM_PER_BLOCK,
        CUDA_DEVICE_PROP_OFF_SHARED_MEM_PER_BLOCK + 8 <= CUDA_DEVICE_PROP_OFF_REGS_PER_BLOCK,
        CUDA_DEVICE_PROP_OFF_REGS_PER_BLOCK + 4 <= CUDA_DEVICE_PROP_OFF_WARP_SIZE,
        CUDA_DEVICE_PROP_OFF_WARP_SIZE + 4 <= CUDA_DEVICE_PROP_OFF_MEM_PITCH,
        CUDA_DEVICE_PROP_OFF_MEM_PITCH + 8 <= CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK,
        CUDA_DEVICE_PROP_OFF_MAX_THREADS_PER_BLOCK + 4 <= CUDA_DEVICE_PROP_OFF_MAX_THREADS_DIM,
        CUDA_DEVICE_PROP_OFF_MAX_THREADS_DIM + 12 <= CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE,
        CUDA_DEVICE_PROP_OFF_MAX_GRID_SIZE + 12 == CUDA_DEVICE_PROP_SAFE_PREFIX_BYTES,
{
}

pub open spec fn capture_transition_ok(prev_active: bool, next_active: bool, is_begin: bool) -> bool {
    if is_begin {
        !prev_active && next_active
    } else {
        prev_active && !next_active
    }
}

pub proof fn lemma_capture_cycle_returns_idle()
    ensures
        capture_transition_ok(false, true, true),
        capture_transition_ok(true, false, false),
        !capture_transition_ok(true, true, true),
        !capture_transition_ok(false, false, false),
{
}

pub open spec fn proc_version_allowed(requested: int, min_required: int) -> bool {
    requested >= min_required
}

pub proof fn lemma_proc_version_monotonic(r1: int, r2: int, min_req: int)
    requires
        proc_version_allowed(r1, min_req),
        r2 >= r1,
    ensures
        proc_version_allowed(r2, min_req),
{
}

pub open spec fn occupancy_blocks(block_size: int, max_threads_per_sm: int, max_blocks_per_sm: int) -> int {
    if block_size <= 0 || block_size > 1024 {
        0
    } else {
        let by_threads = max_threads_per_sm / block_size;
        if by_threads < max_blocks_per_sm { by_threads } else { max_blocks_per_sm }
    }
}

pub proof fn lemma_occupancy_bounded(block_size: int)
    ensures
        0 <= occupancy_blocks(block_size, 2048, 16),
        occupancy_blocks(block_size, 2048, 16) <= 16,
        (0 < block_size && block_size <= 1024) ==>
            occupancy_blocks(block_size, 2048, 16) * block_size <= 2048,
{
    if 0 < block_size && block_size <= 1024 {
        let by_threads = 2048int / block_size;
        assert(by_threads * block_size <= 2048) by (nonlinear_arith)
            requires 0 < block_size && block_size <= 1024, by_threads == 2048int / block_size;
        if by_threads >= 16 {
            assert(16 * block_size <= by_threads * block_size) by (nonlinear_arith)
                requires 0 < block_size && by_threads >= 16;
        }
    }
}

fn main() {}

} // verus!
