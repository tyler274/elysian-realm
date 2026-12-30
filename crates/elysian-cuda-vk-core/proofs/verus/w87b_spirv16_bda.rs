// Standalone Verus formal model for Wave 87 Track 87B (DAB-1558, [M31.2]):
// Production Vulkan 1.3 / SPIR-V 1.6 lowering, VK_KHR_buffer_device_address
// 64-bit bounds checks, bounded structured CFG depth, cooperative-matrix
// stride/negotiation soundness, and content-addressed shader-cache confinement.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const SPIRV_VERSION_1_5: u32 = 0x0001_0500u32;
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600u32;
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64u32;
pub const MAX_COOP_TILE_DIM: u32 = 256u32;
pub const CACHE_KEY_HEX_LEN: usize = 64usize;
pub const MAX_CACHE_ENTRY_BYTES: usize = 16usize * 1024usize * 1024usize;
pub const SHADER_CACHE_HEADER_BYTES: usize = 48usize;

pub open spec fn spec_bda_in_bounds(
    base_va: u64,
    size_bytes: u64,
    ptr: u64,
    access_bytes: u64,
) -> bool {
    base_va > 0 && size_bytes > 0 && ptr > 0 && access_bytes > 0
        && (base_va as nat) + (size_bytes as nat) <= u64::MAX as nat
        && (ptr as nat) + (access_bytes as nat) <= u64::MAX as nat
        && ptr >= base_va
        && (ptr as nat) + (access_bytes as nat) <= (base_va as nat) + (size_bytes as nat)
}

pub fn check_bda_access_in_bounds(
    base_va: u64,
    size_bytes: u64,
    ptr: u64,
    access_bytes: u64,
) -> (ok: bool)
    ensures
        ok == spec_bda_in_bounds(base_va, size_bytes, ptr, access_bytes),
{
    if base_va == 0 || size_bytes == 0 || ptr == 0 || access_bytes == 0 {
        return false;
    }
    if base_va > u64::MAX - size_bytes {
        return false;
    }
    if ptr > u64::MAX - access_bytes {
        return false;
    }
    let end = base_va + size_bytes;
    let access_end = ptr + access_bytes;
    ptr >= base_va && access_end <= end
}

pub proof fn proof_bda_rejects_null_and_overflow()
    ensures
        !spec_bda_in_bounds(0, 64, 0, 4),
        !spec_bda_in_bounds((u64::MAX - 3) as u64, 16, (u64::MAX - 3) as u64, 4),
        spec_bda_in_bounds(0x1000_0000, 4096, 0x1000_0004, 4),
        !spec_bda_in_bounds(0x1000_0000, 4096, 0x1000_0ffd, 4),
{
}

pub open spec fn spec_cfg_depth_ok(depth: u32, max_depth: u32) -> bool {
    depth <= max_depth && max_depth <= MAX_STRUCTURED_CFG_DEPTH
}

pub fn check_cfg_depth_step(cur_depth: u32, max_depth: u32) -> (next: Option<u32>)
    requires
        max_depth <= MAX_STRUCTURED_CFG_DEPTH,
    ensures
        match next {
            Some(d) => d == cur_depth + 1 && spec_cfg_depth_ok(d, max_depth),
            None => cur_depth >= max_depth,
        },
{
    if cur_depth >= max_depth {
        None
    } else {
        Some(cur_depth + 1)
    }
}

pub open spec fn spec_lower_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f')
}

pub fn is_lower_hex_byte(b: u8) -> (ok: bool)
    ensures
        ok == spec_lower_hex_byte(b),
{
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f')
}

pub proof fn proof_hex_confinement_rejects_traversal_and_uppercase()
    ensures
        !spec_lower_hex_byte(b'/'),
        !spec_lower_hex_byte(b'\\'),
        !spec_lower_hex_byte(b'.'),
        !spec_lower_hex_byte(0u8),
        !spec_lower_hex_byte(b'A'),
        spec_lower_hex_byte(b'0'),
        spec_lower_hex_byte(b'f'),
{
}

pub open spec fn spec_coop_mat_stride_ok(rows: u32, cols: u32, stride: u32, is_col_major: bool) -> bool {
    rows > 0 && cols > 0 && rows <= MAX_COOP_TILE_DIM && cols <= MAX_COOP_TILE_DIM
        && if is_col_major { stride >= rows } else { stride >= cols }
}

pub fn check_coop_mat_stride(rows: u32, cols: u32, stride: u32, is_col_major: bool) -> (ok: bool)
    ensures
        ok == spec_coop_mat_stride_ok(rows, cols, stride, is_col_major),
{
    if rows == 0 || cols == 0 || rows > MAX_COOP_TILE_DIM || cols > MAX_COOP_TILE_DIM {
        return false;
    }
    let min_stride = if is_col_major { rows } else { cols };
    stride >= min_stride
}

pub fn negotiate_vk13_caps(
    vulkan_1_3: bool,
    device_bda: bool,
    device_sg_shuffle: bool,
    device_sg_ballot: bool,
    device_sg_arith: bool,
    device_coop_mat: bool,
) -> (caps: (bool, bool, bool, bool, bool, bool))
    ensures
        caps.0 == vulkan_1_3,
        caps.1 == (vulkan_1_3 && device_bda),
        caps.2 == device_sg_shuffle,
        caps.3 == device_sg_ballot,
        caps.4 == device_sg_arith,
        caps.5 == device_coop_mat,
{
    (
        vulkan_1_3,
        vulkan_1_3 && device_bda,
        device_sg_shuffle,
        device_sg_ballot,
        device_sg_arith,
        device_coop_mat,
    )
}

pub proof fn proof_spirv_version_monotonic()
    ensures
        SPIRV_VERSION_1_6 > SPIRV_VERSION_1_5,
        (SPIRV_VERSION_1_6 >> 16) == 1u32,
        ((SPIRV_VERSION_1_6 >> 8) & 0xFFu32) == 6u32,
        (SPIRV_VERSION_1_6 & 0xFF00_00FFu32) == 0u32,
        CACHE_KEY_HEX_LEN == 64usize,
        SHADER_CACHE_HEADER_BYTES == 48usize,
        MAX_CACHE_ENTRY_BYTES == 16_777_216usize,
{
    assert((SPIRV_VERSION_1_6 >> 16) == 1u32) by (bit_vector);
    assert(((SPIRV_VERSION_1_6 >> 8) & 0xFFu32) == 6u32) by (bit_vector);
    assert((SPIRV_VERSION_1_6 & 0xFF00_00FFu32) == 0u32) by (bit_vector);
}

pub proof fn proof_capability_bits_disjoint()
    ensures
        ((1u32 << 0) & (1u32 << 1)) == 0u32,
        ((1u32 << 2) & (1u32 << 3)) == 0u32,
        ((1u32 << 4) & (1u32 << 5)) == 0u32,
{
    assert(((1u32 << 0) & (1u32 << 1)) == 0u32) by (bit_vector);
    assert(((1u32 << 2) & (1u32 << 3)) == 0u32) by (bit_vector);
    assert(((1u32 << 4) & (1u32 << 5)) == 0u32) by (bit_vector);
}

} // verus!

fn main() {}
