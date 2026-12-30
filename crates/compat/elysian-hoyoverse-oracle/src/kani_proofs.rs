//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::latch::{
    AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_INTEGRITY_OK_BIT, ORACLE_MODE1_DONE_BIT,
    ORACLE_PROFILES_MASK,
};
use crate::profiles::{IntegrityCheck, OracleError, validate_integrity_policy};

#[kani::proof]
fn proof_integrity_policy_blocks_all_tamper_flags() {
    let check = IntegrityCheck {
        lockdown_enabled: kani::any(),
        authentic_proc: kani::any(),
        authentic_sysfs: kani::any(),
        authentic_uname: kani::any(),
        bypass_requested: kani::any(),
        spoof_requested: kani::any(),
        patch_requested: kani::any(),
        tamper_requested: kani::any(),
    };
    let res = validate_integrity_policy(&check);
    if res.is_ok() {
        assert!(!check.bypass_requested);
        assert!(!check.spoof_requested);
        assert!(!check.patch_requested);
        assert!(!check.tamper_requested);
        assert!(check.lockdown_enabled);
        assert!(check.authentic_proc);
        assert!(check.authentic_sysfs);
        assert!(check.authentic_uname);
    } else if check.bypass_requested
        || check.spoof_requested
        || check.patch_requested
        || check.tamper_requested
    {
        assert_eq!(res, Err(OracleError::TamperOrBypassDenied));
    } else {
        assert_eq!(res, Err(OracleError::InauthenticEnvironment));
    }
}

#[kani::proof]
fn proof_oracle_latch_mode2_predicate_soundness() {
    let word: u64 = kani::any();
    let ok = AtomicOracleLatch::can_accept_mode2_word(word);
    assert_eq!(
        ok,
        (word & ORACLE_FAULT_BIT) == 0
            && (word & ORACLE_INTEGRITY_OK_BIT) != 0
            && (word & ORACLE_MODE1_DONE_BIT) != 0
            && (word & ORACLE_PROFILES_MASK) == ORACLE_PROFILES_MASK
    );
}
