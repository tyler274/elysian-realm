//! Zero-assumption Kani harnesses for `elysian-fpga-mcp`.

use crate::closure::{
    ClosureBudgets, MAX_CELL_BUDGET, MAX_CLOSURE_ITERS, MAX_RUNTIME_MS, clamp_budgets,
};
use crate::policy::{
    MAX_POLICY_EPOCH, ToolConsent, ToolRiskClass, check_consent, pack_revocation_word,
    unpack_revocation_word,
};

#[kani::proof]
fn kani_revocation_word_roundtrip() {
    let revoked: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_POLICY_EPOCH {
        MAX_POLICY_EPOCH
    } else {
        epoch
    };
    let word = pack_revocation_word(revoked, epoch);
    let (r2, e2) = unpack_revocation_word(word);
    assert_eq!(r2, revoked);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_consent_fail_closed_gate() {
    let allowed_mask: u8 = kani::any();
    let consent_epoch: u64 = kani::any();
    let expires_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let latch_revoked: bool = kani::any();
    let latch_epoch: u64 = kani::any();
    let risk_sel: u8 = kani::any();
    let risk = match risk_sel & 3 {
        0 => ToolRiskClass::ReadOnly,
        1 => ToolRiskClass::Compute,
        2 => ToolRiskClass::HardwareMutating,
        _ => ToolRiskClass::SiliconFlash,
    };
    let consent = ToolConsent {
        allowed_mask,
        epoch: consent_epoch,
        expires_at_ms,
    };
    if check_consent(risk, consent, now_ms, latch_revoked, latch_epoch).is_ok() {
        assert!(!latch_revoked);
        assert_eq!(consent_epoch, latch_epoch);
        assert!(now_ms <= expires_at_ms);
        assert_ne!(allowed_mask & risk.required_bit(), 0);
    }
}

#[kani::proof]
fn kani_closure_budgets_bounded() {
    let b = ClosureBudgets {
        max_iters: kani::any(),
        max_runtime_ms: kani::any(),
        max_cells: kani::any(),
    };
    let c = clamp_budgets(b);
    assert!(c.max_iters >= 1 && c.max_iters <= MAX_CLOSURE_ITERS);
    assert!(c.max_runtime_ms >= 1 && c.max_runtime_ms <= MAX_RUNTIME_MS);
    assert!(c.max_cells >= 1 && c.max_cells <= MAX_CELL_BUDGET);
}
