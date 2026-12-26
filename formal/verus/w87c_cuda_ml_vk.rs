// Standalone Verus model for Wave 87 Track 87C (DAB-1559, M31.3):
// Vulkan 1.3 SPIR-V shader validation, dispatch fallback safety, cooperative-matrix
// gating, FlashAttention tile bounds, and VkFFT-class radix-2 stage invariants.

use vstd::prelude::*;

verus! {

pub const SPV_MAGIC: u32 = 0x0723_0203;
pub const SPV_VERSION_1_6: u32 = 0x0001_0600;
pub const MAX_SPIRV_WORDS: usize = 16384;
pub const ML_SHADER_COUNT: usize = 6;
pub const MAX_FLASH_TILE_SIZE: u32 = 128;
pub const MAX_FFT_STAGE_RADIX: u32 = 2;

pub open spec fn spirv_header_valid_spec(
    len: nat,
    magic: u32,
    version: u32,
    bound: u32,
) -> bool {
    len >= 5
        && len <= (MAX_SPIRV_WORDS as nat)
        && magic == SPV_MAGIC
        && version >= 0x0001_0000
        && version <= SPV_VERSION_1_6
        && bound > 0
}

pub open spec fn dispatch_uses_vulkan_spec(
    vulkan_available: bool,
    is_coop_mat: bool,
    coop_available: bool,
) -> bool {
    vulkan_available && (!is_coop_mat || coop_available)
}

pub open spec fn div_ceil_spec(total: nat, local: nat) -> nat {
    if total == 0 || local == 0 {
        1
    } else {
        ((((total - 1) as nat) / local) + 1) as nat
    }
}

pub open spec fn flash_tile_valid_spec(seq_len: nat, head_dim: nat, tile: nat) -> bool {
    seq_len > 0 && head_dim > 0 && tile > 0 && tile <= (MAX_FLASH_TILE_SIZE as nat)
}

pub open spec fn fft_stages_spec(log2_n: nat, rank: nat) -> nat {
    log2_n * rank
}

pub proof fn no_icd_always_falls_back(is_coop_mat: bool, coop_available: bool)
    ensures
        !dispatch_uses_vulkan_spec(false, is_coop_mat, coop_available),
{
}

pub proof fn coopmat_requires_capability(vulkan_available: bool)
    ensures
        !dispatch_uses_vulkan_spec(vulkan_available, true, false),
        dispatch_uses_vulkan_spec(true, true, true),
{
}

pub proof fn portable_shader_needs_only_vulkan()
    ensures
        dispatch_uses_vulkan_spec(true, false, false),
{
}

pub proof fn spirv_bad_magic_rejected(len: nat, magic: u32, version: u32, bound: u32)
    requires
        magic != SPV_MAGIC,
    ensures
        !spirv_header_valid_spec(len, magic, version, bound),
{
}

pub proof fn spirv_zero_bound_or_short_rejected(len: nat, version: u32, bound: u32)
    ensures
        !spirv_header_valid_spec(0, SPV_MAGIC, version, bound),
        !spirv_header_valid_spec(4, SPV_MAGIC, version, bound),
        !spirv_header_valid_spec(len, SPV_MAGIC, version, 0),
        !spirv_header_valid_spec((MAX_SPIRV_WORDS as nat) + 1, SPV_MAGIC, version, bound),
{
}

pub proof fn spirv_valid_version_bounded(len: nat, magic: u32, version: u32, bound: u32)
    requires
        spirv_header_valid_spec(len, magic, version, bound),
    ensures
        version <= SPV_VERSION_1_6,
        bound > 0,
        len >= 5,
{
}

pub proof fn div_ceil_positive(total: nat, local: nat)
    ensures
        div_ceil_spec(total, local) >= 1,
{
}

pub proof fn div_ceil_covers_total(total: nat, local: nat)
    requires
        total > 0,
        local > 0,
    ensures
        div_ceil_spec(total, local) * local >= total,
{
    assert(((((total - 1) as nat) / local) + 1) * local >= total) by (nonlinear_arith)
        requires
            total > 0,
            local > 0,
    {
    };
}

pub proof fn flash_tile_rejects_zero_and_overflow(seq_len: nat, head_dim: nat)
    ensures
        !flash_tile_valid_spec(0, head_dim, 16),
        !flash_tile_valid_spec(seq_len, 0, 16),
        !flash_tile_valid_spec(seq_len, head_dim, 0),
        !flash_tile_valid_spec(seq_len, head_dim, (MAX_FLASH_TILE_SIZE as nat) + 1),
{
}

pub proof fn fft_stages_monotonic_in_rank(log2_n: nat, r1: nat, r2: nat)
    requires
        r1 <= r2,
    ensures
        fft_stages_spec(log2_n, r1) <= fft_stages_spec(log2_n, r2),
{
    assert(log2_n * r1 <= log2_n * r2) by (nonlinear_arith)
        requires
            r1 <= r2,
    {
    };
}

pub proof fn shader_catalog_bounds_valid()
    ensures
        (ML_SHADER_COUNT as nat) == 6,
        (MAX_FFT_STAGE_RADIX as nat) == 2,
        (MAX_SPIRV_WORDS as nat) >= 5,
{
}

} // verus!

fn main() {}
