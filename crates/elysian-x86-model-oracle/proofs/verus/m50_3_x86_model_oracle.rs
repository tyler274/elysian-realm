// Standalone Verus model for `elysian-x86-model-oracle` (M50.3, DAB-3415).
use vstd::prelude::*;

verus! {

pub const MAX_X86_RUN_STEPS: u64 = 10_000_000;
pub const MAX_X86_RUN_MEM_MIB: u32 = 16_384;
pub const MAX_X86_RUN_TIMEOUT_MS: u32 = 300_000;
pub const MAX_X86_RUN_ARGS: usize = 64;
pub const MAX_X86_RUN_ARG_BYTES: usize = 256;
pub const MAX_X86_RUN_PATH_BYTES: usize = 1024;
pub const MAX_X86_RUN_VCPUS: u16 = 64;

pub const PAGE_SIZE_4K: u64 = 4096;
pub const MAX_PHYS_ADDR: u64 = 0x000F_FFFF_FFFF_FFFF;
pub const MAX_DMA_LEN_BYTES: u64 = 16_777_216;
pub const MAX_SVM_ASID: u32 = 65_535;
pub const MAX_PCID: u16 = 4095;

pub const X86_ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const X86_ORACLE_EPOCH_SHIFT: u32 = 32;
pub const X86_ORACLE_EPOCH_MASK: u32 = 0x7FFF_FFFF;
pub const X86_ORACLE_COUNT_MASK: u32 = 0xFFFF_FFFF;

pub open spec fn spec_is_denylisted(vendor: u16, device: u16) -> bool {
    vendor == 0x144Du16 && (device == 0xA80Au16 || device == 0xA80Cu16)
}

pub open spec fn spec_run_bounds_ok(
    steps: u64,
    mem_mib: u32,
    timeout_ms: u32,
    vcpus: u16,
    argc: usize,
) -> bool {
    steps > 0 && steps <= MAX_X86_RUN_STEPS
        && mem_mib > 0 && mem_mib <= MAX_X86_RUN_MEM_MIB
        && timeout_ms > 0 && timeout_ms <= MAX_X86_RUN_TIMEOUT_MS
        && vcpus > 0 && vcpus <= MAX_X86_RUN_VCPUS
        && argc <= MAX_X86_RUN_ARGS
}

pub fn check_run_bounds(
    steps: u64,
    mem_mib: u32,
    timeout_ms: u32,
    vcpus: u16,
    argc: usize,
) -> (ok: bool)
    ensures
        ok <==> spec_run_bounds_ok(steps, mem_mib, timeout_ms, vcpus, argc),
{
    steps > 0 && steps <= MAX_X86_RUN_STEPS
        && mem_mib > 0 && mem_mib <= MAX_X86_RUN_MEM_MIB
        && timeout_ms > 0 && timeout_ms <= MAX_X86_RUN_TIMEOUT_MS
        && vcpus > 0 && vcpus <= MAX_X86_RUN_VCPUS
        && argc <= MAX_X86_RUN_ARGS
}

pub open spec fn spec_effective_uc(mtrr: u8, pat: u8) -> u8 {
    if mtrr == 0u8 || pat == 0u8 { 0u8 } else { mtrr }
}

pub fn resolve_uc_dominance(mtrr: u8, pat: u8) -> (eff: u8)
    ensures
        (mtrr == 0u8 || pat == 0u8) ==> eff == 0u8,
        eff == spec_effective_uc(mtrr, pat),
{
    if mtrr == 0u8 || pat == 0u8 { 0u8 } else { mtrr }
}

pub open spec fn spec_bar_valid(vendor: u16, device: u16, base: u64, size: u64) -> bool {
    !spec_is_denylisted(vendor, device)
        && size >= PAGE_SIZE_4K
        && (base % size == 0)
        && (base as int + size as int - 1 <= MAX_PHYS_ADDR as int)
}

pub fn check_bar_valid(vendor: u16, device: u16, base: u64, size: u64) -> (ok: bool)
    ensures
        ok <==> spec_bar_valid(vendor, device, base, size),
        spec_is_denylisted(vendor, device) ==> !ok,
{
    if vendor == 0x144Du16 && (device == 0xA80Au16 || device == 0xA80Cu16) {
        return false;
    }
    if size < PAGE_SIZE_4K {
        return false;
    }
    if base % size != 0 {
        return false;
    }
    match base.checked_add(size) {
        Some(end) => (end - 1) <= MAX_PHYS_ADDR,
        None => false,
    }
}

pub open spec fn spec_vmcb_core_ok(asid: u32, svme: bool, vmrun_intercept: bool, cd: bool, nw: bool) -> bool {
    svme && vmrun_intercept && asid > 0 && asid <= MAX_SVM_ASID && !(!cd && nw)
}

pub fn check_vmcb_core(asid: u32, svme: bool, vmrun_intercept: bool, cd: bool, nw: bool) -> (ok: bool)
    ensures
        ok <==> spec_vmcb_core_ok(asid, svme, vmrun_intercept, cd, nw),
{
    svme && vmrun_intercept && asid > 0 && asid <= MAX_SVM_ASID && !(!cd && nw)
}

pub open spec fn spec_wx_ok(writable: bool, executable: bool) -> bool {
    !(writable && executable)
}

pub fn check_wx_ok(writable: bool, executable: bool) -> (ok: bool)
    ensures
        ok <==> spec_wx_ok(writable, executable),
{
    !(writable && executable)
}

pub fn pack_oracle_latch(epoch: u32, count: u32, faulted: bool) -> (raw: u64)
    ensures
        faulted ==> ((raw & X86_ORACLE_FAULT_BIT) != 0),
        !faulted ==> ((raw & X86_ORACLE_FAULT_BIT) == 0),
{
    let fault: u64 = if faulted { X86_ORACLE_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & X86_ORACLE_EPOCH_MASK) as u64) << X86_ORACLE_EPOCH_SHIFT;
    let out: u64 = fault | ep | (count as u64);
    assert(faulted ==> ((out & X86_ORACLE_FAULT_BIT) != 0)) by (bit_vector)
        requires
            fault == (if faulted { X86_ORACLE_FAULT_BIT } else { 0u64 }),
            ep == (((epoch & X86_ORACLE_EPOCH_MASK) as u64) << X86_ORACLE_EPOCH_SHIFT),
            out == (fault | ep | (count as u64)),
            X86_ORACLE_FAULT_BIT == 0x8000_0000_0000_0000u64,
            X86_ORACLE_EPOCH_SHIFT == 32u32,
            X86_ORACLE_EPOCH_MASK == 0x7FFF_FFFFu32;
    assert(!faulted ==> ((out & X86_ORACLE_FAULT_BIT) == 0)) by (bit_vector)
        requires
            fault == (if faulted { X86_ORACLE_FAULT_BIT } else { 0u64 }),
            ep == (((epoch & X86_ORACLE_EPOCH_MASK) as u64) << X86_ORACLE_EPOCH_SHIFT),
            out == (fault | ep | (count as u64)),
            X86_ORACLE_FAULT_BIT == 0x8000_0000_0000_0000u64,
            X86_ORACLE_EPOCH_SHIFT == 32u32,
            X86_ORACLE_EPOCH_MASK == 0x7FFF_FFFFu32;
    out
}

pub proof fn fault_bit_absorbing_or(raw: u64)
    ensures
        ((raw | X86_ORACLE_FAULT_BIT) & X86_ORACLE_FAULT_BIT) != 0,
{
    assert(((raw | X86_ORACLE_FAULT_BIT) & X86_ORACLE_FAULT_BIT) != 0) by (bit_vector)
        requires X86_ORACLE_FAULT_BIT == 0x8000_0000_0000_0000u64;
}

pub fn smoke_checks() {
    let bounds = check_run_bounds(100_000, 512, 10_000, 2, 1);
    assert(bounds);
    let denied = check_bar_valid(0x144D, 0xA80A, 0xFE00_0000, 4096);
    assert(!denied);
    let ok_bar = check_bar_valid(0x10DE, 0x2684, 0xFE00_0000, 4096);
    assert(ok_bar);
    let vmcb = check_vmcb_core(7, true, true, false, false);
    assert(vmcb);
    let wx = check_wx_ok(true, true);
    assert(!wx);
    let eff = resolve_uc_dominance(0, 6);
    assert(eff == 0);
}

} // verus!

fn main() {}
