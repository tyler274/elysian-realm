use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-cuda-vk-core: fatbin decompression bounds, wrapper version gating,
// PTX ISA / SM target ranges, and SASS-only fail-closed invariants (DAB-799).
// ============================================================================

pub spec const MAX_PTX_BYTES: u32 = 16777216;
pub spec const CUDA_ERROR_NO_BINARY_FOR_GPU: i32 = 209;
pub spec const MIN_PTX_MAJOR: u32 = 6;
pub spec const MAX_PTX_MAJOR: u32 = 9;
pub spec const MAX_PTX_MINOR: u32 = 9;
pub spec const MIN_SM_ARCH: u32 = 50;
pub spec const MAX_SM_ARCH: u32 = 120;

pub open spec fn spec_lz4_offset_valid(offset: nat, produced: nat) -> bool {
    offset > 0 && offset <= produced
}

pub proof fn lemma_lz4_rejects_zero_and_oob_offset(offset: nat, produced: nat)
    ensures
        !spec_lz4_offset_valid(0, produced),
        offset > produced ==> !spec_lz4_offset_valid(offset, produced),
{
}

pub open spec fn spec_decompressed_len_ok(out_len: nat, max_len: nat) -> bool {
    max_len <= MAX_PTX_BYTES as nat && out_len <= max_len
}

pub proof fn lemma_decompressed_output_bounded(out_len: nat, max_len: nat)
    requires
        spec_decompressed_len_ok(out_len, max_len),
    ensures
        out_len <= MAX_PTX_BYTES as nat,
{
}

pub open spec fn spec_fatbin_wrapper_valid(magic_ok: bool, version: u32) -> bool {
    magic_ok && (version == 1 || version == 2)
}

pub proof fn lemma_unknown_wrapper_version_rejected(version: u32)
    requires
        version != 1 && version != 2,
    ensures
        !spec_fatbin_wrapper_valid(true, version),
{
}

pub open spec fn spec_ptx_version_supported(major: u32, minor: u32) -> bool {
    major >= MIN_PTX_MAJOR && major <= MAX_PTX_MAJOR && minor <= MAX_PTX_MINOR
}

pub open spec fn spec_sm_arch_supported(arch: u32) -> bool {
    arch >= MIN_SM_ARCH && arch <= MAX_SM_ARCH
}

pub proof fn lemma_ptx_and_sm_ranges_sound(major: u32, minor: u32, arch: u32)
    ensures
        spec_ptx_version_supported(major, minor) ==> (major >= 6 && major <= 9 && minor <= 9),
        spec_sm_arch_supported(arch) ==> (arch >= 50 && arch <= 120),
        !spec_ptx_version_supported(5, 9),
        !spec_ptx_version_supported(10, 0),
        !spec_sm_arch_supported(40),
        !spec_sm_arch_supported(130),
{
}

pub open spec fn spec_fatbin_outcome_code(has_ptx: bool, saw_elf: bool) -> i32 {
    if has_ptx {
        0
    } else if saw_elf {
        CUDA_ERROR_NO_BINARY_FOR_GPU
    } else {
        -1i32
    }
}

pub proof fn lemma_sass_only_fails_closed_with_209(saw_elf: bool)
    ensures
        saw_elf ==> spec_fatbin_outcome_code(false, saw_elf) == 209,
        spec_fatbin_outcome_code(true, saw_elf) == 0,
{
}

pub proof fn witness_fatbin_ptx_properties_reachable()
    ensures
        spec_lz4_offset_valid(4, 16),
        spec_decompressed_len_ok(1024, MAX_PTX_BYTES as nat),
        spec_fatbin_wrapper_valid(true, 1),
        spec_fatbin_wrapper_valid(true, 2),
        spec_ptx_version_supported(9, 0),
        spec_sm_arch_supported(120),
        spec_fatbin_outcome_code(false, true) == CUDA_ERROR_NO_BINARY_FOR_GPU,
{
}

fn main() {}

} // verus!
