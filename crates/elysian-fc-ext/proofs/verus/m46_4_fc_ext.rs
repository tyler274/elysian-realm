//! Standalone Verus invariants for `crates/elysian-fc-ext` (`M46.4`,
//! `DAB-1946`).

use vstd::prelude::*;

verus! {

pub const AMD_EXT_LEAF_FEATURES: u32 = 0x8000_0001u32;
pub const AMD_EXT_LEAF_SVM: u32 = 0x8000_000Au32;
pub const AMD_SVM_ECX_BIT: u32 = 4u32;
pub const AMD_SVM_EDX_SAFE_MASK: u32 = 0x0000_00FFu32;
pub const INTEL_LEAF_FEATURES: u32 = 0x0000_0001u32;
pub const INTEL_VMX_ECX_BIT: u32 = 32u32;

pub const GDB_PORT_MIN: u16 = 1024;
pub const GDB_PORT_MAX: u16 = 65_535;
pub const MAX_GDB_SOCKET_PATH: usize = 108;
pub const GDB_UNIX_SOCKET_MODE: u32 = 0o600;
pub const MAX_VCPUS: u8 = 64;
pub const MIN_MEM_MIB: u32 = 16;
pub const MAX_MEM_MIB: u32 = 65_536;

pub const LC_DRAFT: u8 = 0;
pub const LC_VALIDATED: u8 = 1;
pub const LC_LAUNCHED: u8 = 2;
pub const LC_ABORTED: u8 = 3;

pub open spec fn spec_gdb_tcp_ok(ip0: u8, ip1: u8, ip2: u8, ip3: u8, port: u16) -> bool {
    ip0 == 127u8 && ip1 == 0u8 && ip2 == 0u8 && ip3 == 1u8 && port >= GDB_PORT_MIN
}

pub open spec fn spec_nested_disabled_clears_svm(ecx_and: u32, ecx_or: u32) -> bool {
    (ecx_and & AMD_SVM_ECX_BIT) == 0u32 && ecx_or == 0u32
}

pub open spec fn spec_nested_disabled_clears_vmx(ecx_and: u32, ecx_or: u32) -> bool {
    (ecx_and & INTEL_VMX_ECX_BIT) == 0u32 && ecx_or == 0u32
}

pub open spec fn spec_lc_validate(cur: u8) -> Option<u8> {
    if cur == LC_DRAFT { Some(LC_VALIDATED) } else { None }
}

pub open spec fn spec_lc_launch(cur: u8) -> Option<u8> {
    if cur == LC_VALIDATED { Some(LC_LAUNCHED) } else { None }
}

pub open spec fn spec_vm_geom_ok(vcpus: u8, mem_mib: u32) -> bool {
    vcpus >= 1u8 && vcpus <= MAX_VCPUS && mem_mib >= MIN_MEM_MIB && mem_mib <= MAX_MEM_MIB
}

proof fn lemma_gdb_tcp_rejects_non_loopback_and_priv_ports(
    ip0: u8,
    ip1: u8,
    ip2: u8,
    ip3: u8,
    port: u16,
)
    ensures
        (ip0 != 127u8 || port < GDB_PORT_MIN) ==> !spec_gdb_tcp_ok(ip0, ip1, ip2, ip3, port),
{
}

proof fn lemma_disabled_masks_clear_nested_bits()
    ensures
        spec_nested_disabled_clears_svm(!AMD_SVM_ECX_BIT, 0u32),
        spec_nested_disabled_clears_vmx(!INTEL_VMX_ECX_BIT, 0u32),
{
    assert(((!AMD_SVM_ECX_BIT) & AMD_SVM_ECX_BIT) == 0u32) by (bit_vector);
    assert(((!INTEL_VMX_ECX_BIT) & INTEL_VMX_ECX_BIT) == 0u32) by (bit_vector);
}

proof fn lemma_amd_safe_mask_bounded(raw: u32)
    ensures
        (raw & AMD_SVM_EDX_SAFE_MASK) <= AMD_SVM_EDX_SAFE_MASK,
{
    assert((raw & 0x0000_00FFu32) <= 0x0000_00FFu32) by (bit_vector);
}

proof fn lemma_aborted_lifecycle_is_absorbing()
    ensures
        spec_lc_validate(LC_ABORTED).is_none(),
        spec_lc_launch(LC_ABORTED).is_none(),
        spec_lc_launch(LC_DRAFT).is_none(),
        spec_lc_validate(LC_VALIDATED).is_none(),
{
}

proof fn lemma_vm_geom_bounds(vcpus: u8, mem_mib: u32)
    requires
        spec_vm_geom_ok(vcpus, mem_mib),
    ensures
        vcpus >= 1u8 && vcpus <= 64u8,
        mem_mib >= 16u32 && mem_mib <= 65_536u32,
{
}

fn main() {}

} // verus!
