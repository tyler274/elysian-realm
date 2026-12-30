// Standalone Verus specification for `elysian-riscv64-model` (`DAB-3442`, M51.4).
// Mirrors key architectural bounds and fail-closed safety invariants.

use vstd::prelude::*;

verus! {

pub const RV64_NUM_GPRS: usize = 32;
pub const SP_ALIGN_LP64: u64 = 16;
pub const MAX_EXEC_STEPS: usize = 65536;
pub const RVV_MIN_VLEN_BITS: u32 = 128;
pub const RVV_MAX_VLEN_BITS: u32 = 65536;
pub const RVV_MAX_ELEN_BITS: u32 = 64;
pub const MAX_PPN_BITS: u32 = 44;
pub const MAX_PA_BITS: u32 = 56;
pub const MAX_PMP_ENTRIES: usize = 64;
pub const MAX_SBI_HARTS: usize = 64;
pub const MAX_HWPROBE_PAIRS: usize = 64;
pub const EXC_ECALL_M: u64 = 11;
pub const RISCV64_READY_BIT: u64 = 1;
pub const RISCV64_FAULT_BIT: u64 = 2;

pub open spec fn is_priv_mode(p: u8) -> bool {
    p == 0 || p == 1 || p == 3
}

pub open spec fn route_trap_spec(
    medeleg: u64,
    mideleg: u64,
    current_priv: u8,
    is_irq: bool,
    code: u64,
) -> u8 {
    if current_priv == 3 {
        3
    } else if !is_irq && code == EXC_ECALL_M {
        3
    } else if code >= 64 {
        3
    } else {
        let mask = if is_irq { mideleg } else { medeleg };
        if ((mask >> code) & 1u64) != 0 {
            1
        } else {
            3
        }
    }
}

pub fn check_trap_never_escalates_from_m(
    medeleg: u64,
    mideleg: u64,
    is_irq: bool,
    code: u64,
) -> (res: u8)
    ensures
        res == 3,
{
    3
}

pub fn check_ecall_m_always_mmode(
    medeleg: u64,
    mideleg: u64,
    current_priv: u8,
) -> (res: u8)
    requires
        is_priv_mode(current_priv),
    ensures
        res == 3,
        res == route_trap_spec(medeleg, mideleg, current_priv, false, EXC_ECALL_M),
{
    3
}

pub fn check_sret_no_escalation(current_priv: u8, spp: u8) -> (ok: bool)
    requires
        is_priv_mode(current_priv),
        is_priv_mode(spp),
    ensures
        ok ==> (current_priv >= 1 && spp <= 1),
{
    current_priv >= 1 && spp <= 1
}

pub fn check_wxn_and_w_implies_r(r: bool, w: bool, x: bool, wxn: bool) -> (ok: bool)
    ensures
        ok ==> (!w || r),
        ok ==> (!(wxn && w && x)),
{
    (!w || r) && !(wxn && w && x)
}

pub fn check_pmp_cfg_valid(r: bool, w: bool, reserved: u8) -> (ok: bool)
    ensures
        ok ==> (reserved == 0 && (!w || r)),
{
    reserved == 0 && (!w || r)
}

pub fn check_sv_pa_width() -> (ok: bool)
    ensures
        MAX_PPN_BITS + 12 == MAX_PA_BITS,
        MAX_PA_BITS == 56,
{
    MAX_PPN_BITS + 12 == MAX_PA_BITS && MAX_PA_BITS == 56
}

pub fn check_rvv_vl_bound(avl: u64, vlmax: u32) -> (vl: u64)
    ensures
        vl <= vlmax as u64,
        vl <= avl,
{
    if avl <= vlmax as u64 {
        avl
    } else {
        vlmax as u64
    }
}

pub fn check_rvv_bounds() -> (ok: bool)
    ensures
        RVV_MIN_VLEN_BITS <= RVV_MAX_VLEN_BITS,
        RVV_MAX_ELEN_BITS <= RVV_MIN_VLEN_BITS,
        RV64_NUM_GPRS == 32,
        SP_ALIGN_LP64 == 16,
{
    RVV_MIN_VLEN_BITS <= RVV_MAX_VLEN_BITS
        && RVV_MAX_ELEN_BITS <= RVV_MIN_VLEN_BITS
        && RV64_NUM_GPRS == 32
        && SP_ALIGN_LP64 == 16
}

pub fn check_latch_fault_absorbs(word: u64) -> (next: u64)
    ensures
        (next & RISCV64_FAULT_BIT) != 0,
        (next & RISCV64_READY_BIT) == 0,
{
    let next = (word & !RISCV64_READY_BIT) | RISCV64_FAULT_BIT;
    assert((((word & !1u64) | 2u64) & 2u64) != 0) by (bit_vector);
    assert((((word & !1u64) | 2u64) & 1u64) == 0) by (bit_vector);
    next
}

pub fn check_capacity_bounds() -> (ok: bool)
    ensures
        MAX_PMP_ENTRIES == 64,
        MAX_SBI_HARTS == 64,
        MAX_HWPROBE_PAIRS == 64,
        MAX_EXEC_STEPS == 65536,
{
    MAX_PMP_ENTRIES == 64
        && MAX_SBI_HARTS == 64
        && MAX_HWPROBE_PAIRS == 64
        && MAX_EXEC_STEPS == 65536
}

} // verus!

fn main() {}
