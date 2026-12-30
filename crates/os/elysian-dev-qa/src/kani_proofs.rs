//! Assume-free bounded symbolic Kani proofs for `elysian-dev-qa`.

use crate::latch::{QA_COMPLETE_BIT, QA_FAULT_BIT, pack_qa_latch, unpack_qa_latch};
use crate::metrics::{QaBaselineEntry, QaSample, compare_against_baseline, compute_score_bp};
use crate::suite::{MAX_SCORE_BP, ProbeSuite, ProbeTarget, SCHEMA_VERSION};

#[kani::proof]
fn kani_pack_unpack_latch_roundtrip() {
    let faulted: bool = kani::any();
    let completed: bool = kani::any();
    let epoch: u32 = kani::any();

    let word = pack_qa_latch(faulted, completed, epoch);
    let snap = unpack_qa_latch(word);

    assert_eq!(snap.faulted, faulted);
    assert_eq!(snap.completed, !faulted && completed);
    assert_eq!(snap.epoch, epoch);
    assert!(!(snap.faulted && snap.completed));
}

#[kani::proof]
fn kani_fault_bit_absorbs_complete() {
    let epoch: u32 = kani::any();
    let word = pack_qa_latch(true, true, epoch);
    assert_ne!(word & QA_FAULT_BIT, 0);
    assert_eq!(word & QA_COMPLETE_BIT, 0);
}

#[kani::proof]
fn kani_score_bp_bounded() {
    let passed: u8 = kani::any();
    let total: u8 = kani::any();
    let bp = compute_score_bp(passed as u32, total as u32);
    assert!(bp <= MAX_SCORE_BP);
    if total == 0 {
        assert_eq!(bp, 0);
    } else if passed >= total {
        assert_eq!(bp, MAX_SCORE_BP);
    }
}

#[kani::proof]
fn kani_compare_baseline_no_false_pass() {
    let sample = QaSample {
        schema_version: SCHEMA_VERSION,
        suite: ProbeSuite::ProcStatfsFidelity,
        target: ProbeTarget::L1,
        passed_checks: kani::any(),
        failed_checks: kani::any(),
        p95_latency_us: kani::any(),
        idle_cpu_permille: kani::any(),
        idle_syscalls_per_sec: kani::any(),
        zombies: kani::any(),
        dropped_stdout: kani::any(),
        free_mib: kani::any(),
        reboot_durability_ok: kani::any(),
    };
    let budget = QaBaselineEntry {
        suite: ProbeSuite::ProcStatfsFidelity,
        target: ProbeTarget::L1,
        min_passed_checks: kani::any(),
        max_failed_checks: kani::any(),
        max_p95_latency_us: kani::any(),
        max_idle_cpu_permille: kani::any(),
        max_idle_syscalls_per_sec: kani::any(),
        max_zombies: kani::any(),
        max_dropped_stdout: kani::any(),
        min_free_mib: kani::any(),
        require_reboot_durability: kani::any(),
    };

    let verdict = compare_against_baseline(&sample, &budget).expect("matching schema/suite");
    if verdict.passed {
        assert!(sample.passed_checks >= budget.min_passed_checks);
        assert!(sample.failed_checks <= budget.max_failed_checks);
        assert!(sample.p95_latency_us <= budget.max_p95_latency_us);
        assert!(sample.idle_cpu_permille <= budget.max_idle_cpu_permille);
        assert!(sample.idle_syscalls_per_sec <= budget.max_idle_syscalls_per_sec);
        assert!(sample.zombies <= budget.max_zombies);
        assert!(sample.dropped_stdout <= budget.max_dropped_stdout);
        assert!(sample.free_mib >= budget.min_free_mib);
        assert!(!budget.require_reboot_durability || sample.reboot_durability_ok);
    }
}

#[cfg(feature = "std")]
#[kani::proof]
fn kani_port_and_limits_fail_closed() {
    use crate::runner::{
        MAX_CAPTURE_BYTES, MAX_TIMEOUT_SECS, MIN_PORT, MIN_TIMEOUT_SECS, validate_port_and_limits,
    };
    let port: u16 = kani::any();
    let timeout_secs: u64 = kani::any();
    let max_output_bytes: usize = kani::any();

    let res = validate_port_and_limits(port, timeout_secs, max_output_bytes);
    if res.is_ok() {
        assert!(port >= MIN_PORT);
        assert!(timeout_secs >= MIN_TIMEOUT_SECS && timeout_secs <= MAX_TIMEOUT_SECS);
        assert!(max_output_bytes >= 1 && max_output_bytes <= MAX_CAPTURE_BYTES);
    } else {
        assert!(
            port < MIN_PORT
                || timeout_secs < MIN_TIMEOUT_SECS
                || timeout_secs > MAX_TIMEOUT_SECS
                || max_output_bytes == 0
                || max_output_bytes > MAX_CAPTURE_BYTES
        );
    }
}
