//! Zero-assumption Kani bounded model checking proofs for `elysian-sta`.

use crate::graph::{
    MAX_DERATE_PERMILLE, compute_hold_slack_ps, compute_setup_slack_ps, derated_delay_ps,
    update_tns, update_wns,
};
use crate::power::sum_power_nw;
use crate::sdc::{
    MAX_SDC_INPUT_BYTES, MAX_SDC_LINES, MAX_SDC_NESTING_DEPTH, MAX_SDC_TOTAL_TOKENS,
    validate_sdc_bounds,
};
use crate::status::{MAX_STA_EPOCH, StaJobPhase, pack_sta_state, unpack_sta_state};

#[kani::proof]
fn kani_sdc_bounds_reject_oversize() {
    let bytes: usize = kani::any();
    let lines: usize = kani::any();
    let tokens: usize = kani::any();
    let depth: usize = kani::any();
    let ok = validate_sdc_bounds(bytes, lines, tokens, depth);
    if bytes > MAX_SDC_INPUT_BYTES
        || lines > MAX_SDC_LINES
        || tokens > MAX_SDC_TOTAL_TOKENS
        || depth > MAX_SDC_NESTING_DEPTH
    {
        assert!(!ok);
    } else {
        assert!(ok);
    }
}

#[kani::proof]
fn kani_derate_delay_checked_and_non_negative() {
    let base_ps: i64 = kani::any();
    let derate: i64 = kani::any();
    if let Ok(scaled) = derated_delay_ps(base_ps, derate) {
        assert!((0..=MAX_DERATE_PERMILLE).contains(&derate));
        if base_ps >= 0 {
            assert!(scaled >= 0);
        } else {
            assert!(scaled <= 0);
        }
    }
}

#[kani::proof]
fn kani_slack_and_wns_tns_never_hide_violation() {
    let cur_wns: i64 = kani::any();
    let cur_tns: i64 = kani::any();
    let arr: i64 = kani::any();
    let req: i64 = kani::any();

    if let Ok(setup_slack) = compute_setup_slack_ps(req, arr) {
        assert_eq!(setup_slack, req - arr);
        let next_wns = update_wns(cur_wns, setup_slack);
        assert!(next_wns <= 0);
        if setup_slack < 0 {
            assert!(next_wns <= setup_slack);
        }
        if cur_wns < 0 {
            assert!(next_wns <= cur_wns);
        }
        if let Ok(next_tns) = update_tns(cur_tns, setup_slack) {
            assert!(next_tns <= 0);
            if cur_tns < 0 {
                assert!(next_tns <= cur_tns);
            }
            if setup_slack < 0 {
                assert!(next_tns <= setup_slack);
            }
        }
    }
    if let Ok(hold_slack) = compute_hold_slack_ps(arr, req) {
        assert_eq!(hold_slack, arr - req);
    }
}

#[kani::proof]
fn kani_power_total_monotonic_and_no_wrap() {
    let dyn_nw: u64 = kani::any();
    let stat_nw: u64 = kani::any();
    let int_nw: u64 = kani::any();
    if let Ok(total) = sum_power_nw(dyn_nw, stat_nw, int_nw) {
        assert!(total >= dyn_nw);
        assert!(total >= stat_nw);
        assert!(total >= int_nw);
        assert_eq!(total - dyn_nw - stat_nw, int_nw);
    }
}

#[kani::proof]
fn kani_sta_job_pack_unpack_roundtrip() {
    let epoch: u64 = kani::any();
    let phase_raw: u8 = kani::any();
    if let Some(phase) = StaJobPhase::from_u8(phase_raw) {
        let packed = pack_sta_state(epoch, phase);
        let unpacked = unpack_sta_state(packed).expect("valid phase must unpack");
        let expected_epoch = if epoch > MAX_STA_EPOCH {
            MAX_STA_EPOCH
        } else {
            epoch
        };
        assert_eq!(unpacked.epoch, expected_epoch);
        assert_eq!(unpacked.phase, phase);
    }
}

#[kani::proof]
fn kani_sta_job_absorbing_states() {
    let cur_raw: u8 = kani::any();
    let next_raw: u8 = kani::any();
    if let (Some(cur), Some(next)) = (
        StaJobPhase::from_u8(cur_raw),
        StaJobPhase::from_u8(next_raw),
    ) {
        if cur.is_absorbing() {
            assert!(!cur.can_transition_to(next));
        }
        if cur == StaJobPhase::Idle && next == StaJobPhase::Verified {
            assert!(!cur.can_transition_to(next));
        }
    }
}
