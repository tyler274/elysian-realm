use vstd::prelude::*;

verus! {

pub const MAX_CMDLINE_BYTES: u64 = 4_096;
pub const SHA256_HEX_LEN: u64 = 64;
pub const MAX_BOOT_IMAGE_BYTES: u64 = 268_435_456;
pub const MAX_BOOT_GENERATIONS: u64 = 64;
pub const BOOT_SLOT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const BOOT_SLOT_GEN_MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;

pub open spec fn valid_image_size_spec(bytes: u64) -> bool {
    bytes > 0 && bytes <= MAX_BOOT_IMAGE_BYTES
}

pub open spec fn valid_cmdline_len_spec(len: u64) -> bool {
    len > 0 && len <= MAX_CMDLINE_BYTES
}

pub open spec fn is_safe_cmdline_byte_spec(b: u8) -> bool {
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b' '
        || b == b'_'
        || b == b'.'
        || b == b'/'
        || b == b':'
        || b == b'='
        || b == b'+'
        || b == b','
        || b == b'-'
}

pub open spec fn pack_boot_slot_spec(faulted: bool, generation: u64) -> u64 {
    let f: u64 = if faulted { BOOT_SLOT_FAULT_BIT } else { 0u64 };
    let clamped: u64 = if generation > MAX_BOOT_GENERATIONS { MAX_BOOT_GENERATIONS } else { generation };
    f | (clamped & BOOT_SLOT_GEN_MASK)
}

pub open spec fn unpack_fault(word: u64) -> bool {
    (word & BOOT_SLOT_FAULT_BIT) != 0
}

pub open spec fn unpack_gen(word: u64) -> u64 {
    word & BOOT_SLOT_GEN_MASK
}

pub fn validate_boot_image_size(bytes: u64) -> (ok: bool)
    ensures ok == valid_image_size_spec(bytes),
{
    bytes > 0 && bytes <= MAX_BOOT_IMAGE_BYTES
}

pub fn pack_boot_slot(faulted: bool, generation: u64) -> (word: u64)
    ensures
        word == pack_boot_slot_spec(faulted, generation),
        unpack_fault(word) == faulted,
        unpack_gen(word) <= MAX_BOOT_GENERATIONS,
{
    let f: u64 = if faulted { BOOT_SLOT_FAULT_BIT } else { 0u64 };
    let clamped: u64 = if generation > MAX_BOOT_GENERATIONS { MAX_BOOT_GENERATIONS } else { generation };
    let word = f | (clamped & BOOT_SLOT_GEN_MASK);
    proof {
        assert(unpack_fault(word) == faulted) by (bit_vector)
            requires
                f == (if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }),
                clamped <= 64u64,
                word == (f | (clamped & 0x7FFF_FFFF_FFFF_FFFFu64));
        assert(unpack_gen(word) == clamped) by (bit_vector)
            requires
                f == (if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }),
                clamped <= 64u64,
                word == (f | (clamped & 0x7FFF_FFFF_FFFF_FFFFu64));
    }
    word
}

pub proof fn lemma_boot_fault_absorbing(word: u64)
    ensures unpack_fault(word | BOOT_SLOT_FAULT_BIT) == true,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0) by (bit_vector);
}

pub proof fn lemma_shell_metachars_denied()
    ensures
        !is_safe_cmdline_byte_spec(b';'),
        !is_safe_cmdline_byte_spec(b'|'),
        !is_safe_cmdline_byte_spec(b'&'),
        !is_safe_cmdline_byte_spec(b'$'),
        !is_safe_cmdline_byte_spec(b'`'),
        !is_safe_cmdline_byte_spec(b'\n'),
{
}

pub proof fn lemma_image_boundaries()
    ensures
        !valid_image_size_spec(0u64),
        !valid_image_size_spec(268_435_457u64),
        !valid_cmdline_len_spec(0u64),
        !valid_cmdline_len_spec(4_097u64),
{
}

pub fn main() {}

}
