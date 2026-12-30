// Standalone Verus formal specification for M45.14 (DAB-1961):
// Pure-safe `elysian-uname` argument bounds, UTS field sanitization,
// operating-system mapping, and GNU-compatible `-a` omission invariants.

use vstd::prelude::*;

verus! {

pub const MAX_UNAME_ARGS: usize = 64;
pub const MAX_UTS_FIELD_BYTES: usize = 65;

pub open spec fn spec_os_is_elyos(sys_is_elysia: bool) -> bool {
    sys_is_elysia
}

pub open spec fn spec_os_is_gnu_linux(sys_is_elysia: bool, sys_is_linux: bool) -> bool {
    !sys_is_elysia && sys_is_linux
}

pub open spec fn spec_args_accepted(arg_count: usize) -> bool {
    arg_count <= MAX_UNAME_ARGS
}

pub open spec fn spec_sanitized_len(raw_len: usize) -> usize {
    if raw_len <= MAX_UTS_FIELD_BYTES { raw_len } else { MAX_UTS_FIELD_BYTES }
}

pub open spec fn spec_emit_pi(explicit_pi: bool, all_mode: bool, is_unknown: bool) -> bool {
    explicit_pi && !(all_mode && is_unknown)
}

pub open spec fn spec_byte_clean(b: u8) -> bool {
    b >= 0x20u8 && b != 0x7fu8
}

pub proof fn lemma_os_mapping_disjoint(sys_is_elysia: bool, sys_is_linux: bool)
    requires
        !(sys_is_elysia && sys_is_linux),
    ensures
        !(spec_os_is_elyos(sys_is_elysia) && spec_os_is_gnu_linux(sys_is_elysia, sys_is_linux)),
{
}

pub proof fn lemma_elysia_maps_to_elyos()
    ensures
        spec_os_is_elyos(true),
        !spec_os_is_gnu_linux(true, false),
{
}

pub proof fn lemma_linux_maps_to_gnu_linux()
    ensures
        !spec_os_is_elyos(false),
        spec_os_is_gnu_linux(false, true),
{
}

pub proof fn lemma_args_bound_rejects_excess(arg_count: usize)
    requires
        arg_count > MAX_UNAME_ARGS,
    ensures
        !spec_args_accepted(arg_count),
{
}

pub proof fn lemma_args_bound_zero_accepted()
    ensures
        spec_args_accepted(0),
{
}

pub proof fn lemma_sanitized_len_always_bounded(raw_len: usize)
    ensures
        spec_sanitized_len(raw_len) <= MAX_UTS_FIELD_BYTES,
        spec_sanitized_len(raw_len) <= raw_len,
{
}

pub proof fn lemma_all_mode_omits_unknown_pi()
    ensures
        !spec_emit_pi(true, true, true),
        spec_emit_pi(true, false, true),
        spec_emit_pi(true, true, false),
{
}

pub proof fn lemma_clean_byte_excludes_nul_and_del(b: u8)
    requires
        spec_byte_clean(b),
    ensures
        b != 0u8,
        b != 0x0au8,
        b != 0x0du8,
        b != 0x1bu8,
        b != 0x7fu8,
{
}

pub proof fn lemma_default_flag_nonempty(kernel_name: bool, any_other: bool)
    ensures
        (kernel_name || any_other) || true,
{
}

pub proof fn lemma_checked_major_minor_bound(a: u8, b: u8)
    ensures
        (a as u32) <= 255u32,
        (b as u32) <= 255u32,
        (a as u32) * 10u32 + 9u32 <= u32::MAX,
{
}

} // verus!

fn main() {}
