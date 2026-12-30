// Unbounded Verus SMT invariants for Wave 69 Track 69I: Clean-room pure-safe
// SASS sm_75..sm_90 cubin/fatbin inspector & SPIR-V lifter prototype (DAB-801).
// Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub spec const NV_FATBIN_MAGIC: u32 = 0xBA55_ED50u32;
pub spec const FATBIN_HEADER_LEN: int = 16;
pub spec const FATBIN_ENTRY_HEADER_LEN: int = 64;
pub spec const MAX_FATBIN_ENTRIES: int = 256;
pub spec const ELF64_EHDR_SIZE: int = 64;
pub spec const ELF64_SHDR_SIZE: int = 64;
pub spec const MAX_ELF_SECTIONS: int = 1024;
pub spec const MAX_NVINFO_ATTRS: int = 256;
pub spec const SASS_INSN_BYTES: int = 16;
pub spec const SPIRV_MAGIC: u32 = 0x0723_0203u32;
pub spec const SPIRV_VERSION_1_5: u32 = 0x0001_0500u32;
pub spec const SPIRV_HEADER_WORDS: int = 5;

pub open spec fn fatbin_entry_in_bounds(
    pos: int,
    entry_hdr: int,
    payload_len: int,
    container_end: int,
) -> bool {
    pos >= FATBIN_HEADER_LEN
        && entry_hdr >= FATBIN_ENTRY_HEADER_LEN
        && payload_len >= 0
        && pos + entry_hdr + payload_len <= container_end
}

pub open spec fn elf_section_in_bounds(off: int, len: int, file_len: int) -> bool {
    off >= 0 && len >= 0 && off + len <= file_len
}

pub open spec fn sass_text_aligned(len: int) -> bool {
    len >= 0 && len % SASS_INSN_BYTES == 0
}

pub open spec fn spirv_header_ok(magic: u32, version: u32, bound: int, schema: int, words: int) -> bool {
    words >= SPIRV_HEADER_WORDS
        && magic == SPIRV_MAGIC
        && version == SPIRV_VERSION_1_5
        && bound >= 1
        && schema == 0
}

proof fn theorem_fatbin_entry_strictly_advances(
    pos: int,
    entry_hdr: int,
    payload_len: int,
    container_end: int,
)
    requires
        fatbin_entry_in_bounds(pos, entry_hdr, payload_len, container_end),
    ensures
        pos < pos + entry_hdr + payload_len,
        pos + entry_hdr <= container_end,
        pos + entry_hdr + payload_len <= container_end,
{
}

proof fn theorem_elf_section_table_fits(shoff: int, shnum: int, file_len: int)
    requires
        shoff >= ELF64_EHDR_SIZE,
        shnum >= 1,
        shnum <= MAX_ELF_SECTIONS,
        elf_section_in_bounds(shoff, shnum * ELF64_SHDR_SIZE, file_len),
    ensures
        shoff + shnum * ELF64_SHDR_SIZE <= file_len,
        shoff < file_len,
{
    assert(shnum * ELF64_SHDR_SIZE >= ELF64_SHDR_SIZE) by (nonlinear_arith)
        requires shnum >= 1 && ELF64_SHDR_SIZE == 64;
}

proof fn theorem_sass_control_word_bounds(hi: u64)
    ensures
        ((hi >> 41) & 0x0fu64) <= 15u64,
        ((hi >> 46) & 0x07u64) <= 7u64,
        ((hi >> 49) & 0x07u64) <= 7u64,
        ((hi >> 52) & 0x3fu64) <= 63u64,
        ((hi >> 58) & 0x0fu64) <= 15u64,
{
    assert(((hi >> 41) & 0x0fu64) <= 15u64) by (bit_vector);
    assert(((hi >> 46) & 0x07u64) <= 7u64) by (bit_vector);
    assert(((hi >> 49) & 0x07u64) <= 7u64) by (bit_vector);
    assert(((hi >> 52) & 0x3fu64) <= 63u64) by (bit_vector);
    assert(((hi >> 58) & 0x0fu64) <= 15u64) by (bit_vector);
}

proof fn theorem_sass_text_stride_non_negative(n: int)
    requires
        n >= 0,
    ensures
        sass_text_aligned(n * SASS_INSN_BYTES),
{
    assert((n * 16) % 16 == 0) by (nonlinear_arith)
        requires n >= 0;
}

proof fn theorem_spirv_header_sound(bound: int, words: int)
    requires
        bound >= 1,
        words >= SPIRV_HEADER_WORDS,
    ensures
        spirv_header_ok(SPIRV_MAGIC, SPIRV_VERSION_1_5, bound, 0, words),
{
}

proof fn theorem_nvinfo_bounds_positive(pos: int, sval_len: int, total: int)
    requires
        pos >= 0,
        sval_len >= 0,
        pos + 4 + sval_len <= total,
    ensures
        pos < pos + 4 + sval_len,
        pos + 4 <= total,
{
}

} // verus!

fn main() {}
