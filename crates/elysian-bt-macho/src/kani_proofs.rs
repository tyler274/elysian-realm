//! Bounded, zero-`kani::assume` CBMC proofs for `elysian-bt-macho`.

use crate::bt_planner::{
    Arch, BtError, HostPageSize, MemModel, TranslationRequest, VectorCap, lower_vector,
    plan_translation,
};
use crate::dyld_commpage::{
    ARM64_COMMPAGE_BASE, COMMPAGE_SIZE, CommpageLayout, X86_64_COMMPAGE_BASE,
    validate_commpage_layout,
};
use crate::macho::FatSlice;

#[kani::proof]
fn kani_fat_slice_overlap_symmetric_and_overflow_safe() {
    let o1: u64 = kani::any();
    let s1: u64 = kani::any();
    let o2: u64 = kani::any();
    let s2: u64 = kani::any();
    let a = FatSlice {
        cputype: 0,
        cpusubtype: 0,
        offset: o1,
        size: s1,
        align: 0,
    };
    let b = FatSlice {
        cputype: 0,
        cpusubtype: 0,
        offset: o2,
        size: s2,
        align: 0,
    };
    assert_eq!(a.overlaps(b), b.overlaps(a));
}

#[kani::proof]
fn kani_commpage_rejects_overlap_and_bad_base() {
    let use_arm64: bool = kani::any();
    let arch = if use_arm64 { Arch::Arm64 } else { Arch::X86_64 };
    let base: u64 = kani::any();
    let us: u64 = kani::any();
    let ue: u64 = kani::any();
    let layout = CommpageLayout {
        arch,
        base,
        size: COMMPAGE_SIZE,
        version: 13,
    };
    if validate_commpage_layout(layout, us, ue).is_ok() {
        let expected = if use_arm64 {
            ARM64_COMMPAGE_BASE
        } else {
            X86_64_COMMPAGE_BASE
        };
        assert_eq!(base, expected);
        assert!(!(us < expected + COMMPAGE_SIZE && expected < ue));
    }
}

#[kani::proof]
fn kani_vector_lowering_always_covers_guest_width() {
    let gw: u16 = kani::any();
    let hw: u16 = kani::any();
    let g = VectorCap::Sve2 { vl_bits: gw };
    let h = VectorCap::Sve2 { vl_bits: hw };
    if let Ok(plan) = lower_vector(g, h) {
        assert!(gw >= 128 && gw <= 2048 && gw % 128 == 0);
        assert!(hw >= 128 && hw <= 2048 && hw % 128 == 0);
        assert!(plan.slices_per_op >= 1);
        assert!(u32::from(plan.slices_per_op) * u32::from(hw) >= u32::from(gw));
    }
}

#[kani::proof]
fn kani_translation_planner_rejects_same_arch_and_sets_tso() {
    let req = TranslationRequest {
        guest_arch: Arch::X86_64,
        host_arch: Arch::X86_64,
        guest_mem_model: MemModel::Tso,
        host_mem_model: MemModel::Tso,
        guest_page: HostPageSize::P4K,
        host_page: HostPageSize::P4K,
        guest_vec: VectorCap::Avx512,
        host_vec: VectorCap::Avx512,
    };
    assert_eq!(plan_translation(req), Err(BtError::SameArchitecture));

    let cross = TranslationRequest {
        host_arch: Arch::Arm64,
        host_mem_model: MemModel::Weak,
        host_page: HostPageSize::P16K,
        host_vec: VectorCap::Neon128,
        ..req
    };
    let plan = plan_translation(cross).unwrap();
    assert!(plan.insert_tso_barriers);
    assert!(plan.request_hw_tso);
    assert_eq!(plan.vector_plan.slices_per_op, 4);
}

#[kani::proof]
fn kani_tb_wx_invariant_and_overlap_symmetry() {
    use crate::tb_cache::{TbEntry, TbState, can_transition_tb};

    let raw_state: u8 = kani::any();
    let st = match raw_state % 5 {
        0 => TbState::Empty,
        1 => TbState::Compiling,
        2 => TbState::Executable,
        3 => TbState::Invalidating,
        _ => TbState::Reclaimable,
    };
    let perm = st.wx_perm();
    assert!(!(perm.writable && perm.executable));
    if can_transition_tb(st, TbState::Executable) {
        assert_eq!(st, TbState::Compiling);
    }

    let g_pc: u64 = kani::any();
    let g_len: u64 = kani::any();
    let s: u64 = kani::any();
    let l: u64 = kani::any();
    let e = TbEntry {
        guest_arch: Arch::X86_64,
        host_arch: Arch::Arm64,
        guest_pc: g_pc,
        guest_len: g_len,
        host_pc: 0,
        host_len: 4,
        epoch: 1,
    };
    let other = TbEntry {
        guest_pc: s,
        guest_len: l,
        ..e
    };
    assert_eq!(
        e.overlaps_guest_range(s, l),
        other.overlaps_guest_range(g_pc, g_len)
    );
}

#[kani::proof]
fn kani_mem_barrier_tso_on_weak_inserts_ordering() {
    use crate::mem_barrier::{Arm64Barrier, GuestMemOp, lower_mem_op_to_arm64};

    let ld = lower_mem_op_to_arm64(GuestMemOp::PlainLoad, MemModel::Tso, MemModel::Weak);
    assert_eq!(ld.host_op, Arm64Barrier::Ldar);
    assert!(ld.needs_acquire);
    let st = lower_mem_op_to_arm64(GuestMemOp::PlainStore, MemModel::Tso, MemModel::Weak);
    assert_eq!(st.host_op, Arm64Barrier::Stlr);
    assert!(st.needs_release);
    let mf = lower_mem_op_to_arm64(GuestMemOp::Mfence, MemModel::Tso, MemModel::Weak);
    assert_eq!(mf.host_op, Arm64Barrier::DmbIsh);
    assert!(mf.needs_full_fence);
}

#[kani::proof]
fn kani_syscall_marshal_wx_rejected_and_errno_roundtrips() {
    use crate::flags_syscall::{
        PROT_EXEC, PROT_WRITE, SyscallAbi, SyscallError, SyscallFrame, marshal_syscall_frame,
        translate_errno_return,
    };

    let prot: u64 = kani::any();
    let frame = SyscallFrame {
        abi: SyscallAbi::LinuxX86_64,
        num: 9,
        args: [0, 4096, prot, 0, 0, 0],
    };
    let res = marshal_syscall_frame(frame, SyscallAbi::DarwinArm64);
    if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
        assert_eq!(res, Err(SyscallError::WxViolation));
    } else {
        assert!(res.is_ok());
    }

    let errno: i64 = kani::any();
    if (-4095..0).contains(&errno) {
        let (pos, carry) = translate_errno_return(
            SyscallAbi::LinuxX86_64,
            SyscallAbi::DarwinArm64,
            errno,
            false,
        );
        assert!(carry && pos == -errno);
        let (neg, carry2) =
            translate_errno_return(SyscallAbi::DarwinArm64, SyscallAbi::LinuxX86_64, pos, carry);
        assert!(!carry2 && neg == errno);
    }
}
