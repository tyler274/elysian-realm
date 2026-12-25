//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-ecosystem`.

use crate::backends::{
    ALL_KNOWN_FEATURE_BITS, BACKEND_COUNT, BackendFeature, BackendKind, backend_caps,
    default_backend_matrix,
};
use crate::ledger::{
    LEDGER_COUNTER_MAX, LEDGER_FINALIZED_SHIFT, ledger_record_step, pack_ledger_state,
    unpack_ledger_state,
};
use crate::registry::{SuiteStatus, is_transition_monotonic, status_rank};
use crate::suites::{
    CUDA_SAMPLE_CATEGORY_COUNT, EXTERNAL_FRAMEWORK_COUNT, FIRST_PARTY_WORKLOAD_COUNT,
    default_cuda_samples_matrix, default_framework_manifests, default_workload_manifests,
};
use crate::tolerance::{ToleranceSpec, is_within_scaled_tolerance, is_within_tolerance};

fn status_from_idx(idx: u8) -> SuiteStatus {
    match idx & 3 {
        0 => SuiteStatus::Fail,
        1 => SuiteStatus::Skipped,
        2 => SuiteStatus::Xfail,
        _ => SuiteStatus::Pass,
    }
}

#[kani::proof]
fn prove_status_rank_and_monotonic_transition() {
    let a = status_from_idx(kani::any());
    let b = status_from_idx(kani::any());
    let c = status_from_idx(kani::any());

    assert!(is_transition_monotonic(a, a));
    if is_transition_monotonic(a, b) && is_transition_monotonic(b, a) {
        assert_eq!(status_rank(a), status_rank(b));
    }
    if is_transition_monotonic(a, b) && is_transition_monotonic(b, c) {
        assert!(is_transition_monotonic(a, c));
    }
    assert!(!is_transition_monotonic(
        SuiteStatus::Pass,
        SuiteStatus::Fail
    ));
    assert!(!is_transition_monotonic(
        SuiteStatus::Pass,
        SuiteStatus::Xfail
    ));
    assert!(!is_transition_monotonic(
        SuiteStatus::Xfail,
        SuiteStatus::Fail
    ));
}

#[kani::proof]
fn prove_backend_matrix_complete() {
    let matrix = default_backend_matrix();
    assert_eq!(matrix.len(), BACKEND_COUNT);

    let mut seen_mask: u8 = 0;
    let mut software_count: u8 = 0;
    for caps in matrix {
        let idx = caps.kind.index();
        assert!(idx < BACKEND_COUNT);
        let bit = 1u8 << idx;
        assert_eq!(seen_mask & bit, 0);
        seen_mask |= bit;
        assert_eq!(caps.features & !ALL_KNOWN_FEATURE_BITS, 0);
        assert!(caps.supports(BackendFeature::COMPUTE_SHADER));
        assert!(caps.max_workgroup_invocations > 0);
        assert!(caps.max_shared_memory_bytes > 0);
        if !caps.requires_hardware {
            software_count += 1;
            assert_eq!(caps.kind, BackendKind::Lavapipe);
        }
    }
    assert_eq!(seen_mask, (1u8 << BACKEND_COUNT) - 1);
    assert_eq!(software_count, 1);

    let lava = backend_caps(BackendKind::Lavapipe);
    assert!(
        lava.check_requirements(BackendFeature::COOP_MATRIX)
            .is_err()
    );
}

#[kani::proof]
fn prove_suite_and_workload_manifests_valid() {
    let samples = default_cuda_samples_matrix();
    assert_eq!(samples.len(), CUDA_SAMPLE_CATEGORY_COUNT);
    let mut seen_mask: u8 = 0;
    for spec in samples {
        let idx = spec.category.index();
        assert!(idx < CUDA_SAMPLE_CATEGORY_COUNT);
        let bit = 1u8 << idx;
        assert_eq!(seen_mask & bit, 0);
        seen_mask |= bit;
        assert!(spec.validate().is_ok());
    }
    assert_eq!(seen_mask, 0xFF);

    let frameworks = default_framework_manifests();
    assert_eq!(frameworks.len(), EXTERNAL_FRAMEWORK_COUNT);
    for manifest in frameworks {
        assert!(manifest.validate().is_ok());
    }

    let workloads = default_workload_manifests();
    assert_eq!(workloads.len(), FIRST_PARTY_WORKLOAD_COUNT);
    for manifest in workloads {
        assert!(manifest.validate().is_ok());
    }
}

#[kani::proof]
fn prove_ledger_pack_unpack_roundtrip() {
    let pass = (kani::any::<u16>() as u64) & LEDGER_COUNTER_MAX;
    let xfail = (kani::any::<u16>() as u64) & LEDGER_COUNTER_MAX;
    let fail = (kani::any::<u16>() as u64) & LEDGER_COUNTER_MAX;
    let skipped = (kani::any::<u16>() as u64) & LEDGER_COUNTER_MAX;
    let finalized: bool = kani::any();

    let packed = pack_ledger_state(pass, xfail, fail, skipped, finalized);
    let unpacked = unpack_ledger_state(packed);

    assert_eq!(unpacked.pass, pass);
    assert_eq!(unpacked.xfail, xfail);
    assert_eq!(unpacked.fail, fail);
    assert_eq!(unpacked.skipped, skipped);
    assert_eq!(unpacked.finalized, finalized);
    assert_eq!(unpacked.total(), pass + xfail + fail + skipped);
}

#[kani::proof]
fn prove_ledger_record_step_preserves_invariants() {
    let raw: u64 = kani::any();
    let status = status_from_idx(kani::any());
    let before = unpack_ledger_state(raw);
    let finalized_bit = 1u64 << LEDGER_FINALIZED_SHIFT;

    match ledger_record_step(raw, status) {
        None => {
            let lane_full = match status {
                SuiteStatus::Pass => before.pass >= LEDGER_COUNTER_MAX,
                SuiteStatus::Xfail => before.xfail >= LEDGER_COUNTER_MAX,
                SuiteStatus::Fail => before.fail >= LEDGER_COUNTER_MAX,
                SuiteStatus::Skipped => before.skipped >= LEDGER_COUNTER_MAX,
            };
            assert!(before.finalized || lane_full);
        }
        Some(next_raw) => {
            assert_eq!(raw & finalized_bit, 0);
            assert_eq!(next_raw & finalized_bit, 0);
            let after = unpack_ledger_state(next_raw);
            assert_eq!(after.total(), before.total() + 1);
            match status {
                SuiteStatus::Pass => {
                    assert_eq!(after.pass, before.pass + 1);
                    assert_eq!(after.xfail, before.xfail);
                    assert_eq!(after.fail, before.fail);
                    assert_eq!(after.skipped, before.skipped);
                }
                SuiteStatus::Xfail => {
                    assert_eq!(after.pass, before.pass);
                    assert_eq!(after.xfail, before.xfail + 1);
                    assert_eq!(after.fail, before.fail);
                    assert_eq!(after.skipped, before.skipped);
                }
                SuiteStatus::Fail => {
                    assert_eq!(after.pass, before.pass);
                    assert_eq!(after.xfail, before.xfail);
                    assert_eq!(after.fail, before.fail + 1);
                    assert_eq!(after.skipped, before.skipped);
                }
                SuiteStatus::Skipped => {
                    assert_eq!(after.pass, before.pass);
                    assert_eq!(after.xfail, before.xfail);
                    assert_eq!(after.fail, before.fail);
                    assert_eq!(after.skipped, before.skipped + 1);
                }
            }
        }
    }
}

#[kani::proof]
fn prove_tolerance_nan_inf_and_scaled_bounds() {
    assert!(ToleranceSpec::new(-1.0, 0.0).is_err());
    assert!(ToleranceSpec::new(0.0, -1.0).is_err());
    assert!(ToleranceSpec::new(f64::NAN, 0.0).is_err());
    assert!(ToleranceSpec::new(f64::INFINITY, 0.0).is_err());

    let strict = ToleranceSpec::fp32_strict();
    assert!(!is_within_tolerance(f64::NAN, 0.0, strict));
    assert!(!is_within_tolerance(0.0, f64::NAN, strict));
    assert!(!is_within_tolerance(f64::INFINITY, 1.0, strict));
    assert!(!is_within_tolerance(1.0, f64::NEG_INFINITY, strict));

    let actual = kani::any::<u16>() as u64;
    let expected = kani::any::<u16>() as u64;
    let atol = kani::any::<u8>() as u64;
    let delta = kani::any::<u8>() as u64;
    let rtol_num = kani::any::<u8>() as u64;
    let rtol_den = (kani::any::<u8>() as u64) + 1;

    assert!(is_within_scaled_tolerance(
        expected, expected, atol, rtol_num, rtol_den
    ));
    assert!(!is_within_scaled_tolerance(
        actual, expected, atol, rtol_num, 0
    ));

    if is_within_scaled_tolerance(actual, expected, atol, rtol_num, rtol_den) {
        assert!(is_within_scaled_tolerance(
            actual,
            expected,
            atol + delta,
            rtol_num,
            rtol_den
        ));
    }
}
