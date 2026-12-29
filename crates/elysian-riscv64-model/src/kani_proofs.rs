//! Assume-free Kani bounded model-checking proofs for `elysian-riscv64-model`.

use crate::error::ModelError;
use crate::hwprobe::{HwprobeProfile, evaluate_hwprobe_pair};
use crate::isa::{DecodedInsn, Rv64Reg, Rv64State, step_rv64};
use crate::mmu::{
    MemAccess, PTE_A, PTE_D, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PageSize, SatpMode, SvPte,
    TranslationContext, translate_sv_leaf,
};
use crate::pmp::{PmpCfg, PmpEntry, check_pmp_access};
use crate::rvv::{Lmul, RvvConfig, Sew, compute_vlmax, vsetvl};
use crate::trap::{DelegationConfig, PrivilegeMode, TrapCause, route_trap, validate_sret};

#[kani::proof]
fn kani_x0_stays_zero_after_step() {
    let imm: i16 = kani::any();
    let x0 = Rv64Reg::new(0).unwrap();
    let mut state = Rv64State::new(0x8000_0000, PrivilegeMode::Supervisor).unwrap();
    let _ = step_rv64(
        &mut state,
        DecodedInsn::Addi {
            rd: x0,
            rs1: x0,
            imm,
        },
    );
    assert_eq!(state.read_reg(x0), 0);
}

#[kani::proof]
fn kani_trap_never_delegates_from_mmode() {
    let medeleg: u64 = kani::any();
    let mideleg: u64 = kani::any();
    let is_irq: bool = kani::any();
    let code: u64 = kani::any();
    let deleg = DelegationConfig { medeleg, mideleg };
    let cause = TrapCause {
        is_interrupt: is_irq,
        code,
    };
    assert_eq!(
        route_trap(deleg, PrivilegeMode::Machine, cause),
        PrivilegeMode::Machine
    );
}

#[kani::proof]
fn kani_sret_never_escalates_to_mmode() {
    let spp_bits: u8 = kani::any();
    let spie: bool = kani::any();
    let sepc: u64 = kani::any();
    if let Ok(spp) = PrivilegeMode::from_bits(spp_bits) {
        let res = validate_sret(PrivilegeMode::Supervisor, spp, spie, sepc);
        if spp == PrivilegeMode::Machine {
            assert_eq!(res, Err(ModelError::TrapDelegationDenied));
        }
    }
}

#[kani::proof]
fn kani_sv_wxn_rejects_writable_executable() {
    let ppn: u64 = kani::any();
    let raw = PTE_V | PTE_R | PTE_W | PTE_X | PTE_A | PTE_D | ((ppn & 0x0fff) << 10);
    let ctx = TranslationContext {
        mode: SatpMode::Sv39,
        priv_mode: PrivilegeMode::Supervisor,
        sum: false,
        mxr: false,
        wxn_policy: true,
    };
    let res = translate_sv_leaf(
        ctx,
        0x1000,
        SvPte::new(raw),
        PageSize::Size4K,
        MemAccess::Exec,
    );
    assert_eq!(res, Err(ModelError::WwxViolation));
}

#[kani::proof]
fn kani_sv_user_page_blocked_for_smode_exec() {
    let ppn: u64 = kani::any();
    let sum: bool = kani::any();
    let raw = PTE_V | PTE_R | PTE_X | PTE_U | PTE_A | ((ppn & 0x0fff) << 10);
    let ctx = TranslationContext {
        mode: SatpMode::Sv48,
        priv_mode: PrivilegeMode::Supervisor,
        sum,
        mxr: false,
        wxn_policy: true,
    };
    let res = translate_sv_leaf(
        ctx,
        0x2000,
        SvPte::new(raw),
        PageSize::Size4K,
        MemAccess::Exec,
    );
    assert_eq!(res, Err(ModelError::PermissionDenied));
}

#[kani::proof]
fn kani_pmp_empty_denies_smode_allows_mmode() {
    let pa: u64 = kani::any();
    let empty: [PmpEntry; 0] = [];
    if pa < u64::MAX - 8 {
        assert_eq!(
            check_pmp_access(&empty, pa, 4, MemAccess::Read, PrivilegeMode::Supervisor),
            Err(ModelError::PmpDenied)
        );
        assert_eq!(
            check_pmp_access(&empty, pa, 4, MemAccess::Read, PrivilegeMode::Machine),
            Ok(())
        );
    }
}

#[kani::proof]
fn kani_pmp_cfg_rejects_write_without_read() {
    let raw: u8 = kani::any();
    let has_w = (raw & 0x02) != 0;
    let has_r = (raw & 0x01) != 0;
    if has_w && !has_r {
        assert_eq!(PmpCfg::decode(raw), Err(ModelError::InvalidPmpConfig));
    }
}

#[kani::proof]
fn kani_rvv_vsetvl_never_exceeds_vlmax() {
    let avl: u64 = kani::any();
    let cfg = RvvConfig {
        vlen_bits: 128,
        elen_bits: 64,
    };
    // SEW=32 (2 << 3 = 16), LMUL=M2 (1) -> vtype_raw = 17.
    let (vl, vt) = vsetvl(cfg, avl, (2u64 << 3) | 1);
    let vlmax = compute_vlmax(cfg, Sew::E32, Lmul::M2).unwrap();
    assert!(!vt.vill);
    assert!(vl <= vlmax as u64);
}

#[kani::proof]
fn kani_hwprobe_unknown_key_fails_closed() {
    let key: i64 = kani::any();
    if !(0..=6).contains(&key) {
        let pair = evaluate_hwprobe_pair(HwprobeProfile::baseline_rv64gcv(), key);
        assert_eq!(pair.key, -1);
        assert_eq!(pair.value, 0);
    }
}
