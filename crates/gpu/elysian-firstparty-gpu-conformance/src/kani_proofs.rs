//! Zero-`kani::assume` bounded formal verification harnesses for
//! `elysian-firstparty-gpu-conformance`.

use crate::ConformanceError;
use crate::catalog::{FirstPartyWorkload, LicenseClass};
use crate::ledger::{MAX_LEDGER_COUNT, pack_ledger, unpack_ledger};
use crate::policy::{
    LicenseMode, WorkloadSample, WorkloadStatus, check_license_allowed, evaluate_workload,
};

#[kani::proof]
fn kani_commercial_blocks_cc_by_nc_unconditionally() {
    let has_attr: bool = kani::any();
    let is_nc: bool = kani::any();
    let is_cc: bool = kani::any();
    let mode = if is_nc {
        LicenseMode::NonCommercial
    } else {
        LicenseMode::Commercial
    };
    let class = if is_cc {
        LicenseClass::CcByNc40
    } else {
        LicenseClass::Permissive
    };
    let res = check_license_allowed(mode, class, has_attr);
    match (mode, class, has_attr) {
        (LicenseMode::Commercial, LicenseClass::CcByNc40, _) => {
            assert_eq!(res, Err(ConformanceError::LicenseBlocked));
        }
        (LicenseMode::NonCommercial, LicenseClass::CcByNc40, false) => {
            assert_eq!(res, Err(ConformanceError::MissingAttribution));
        }
        _ => {
            assert_eq!(res, Ok(()));
        }
    }
}

#[kani::proof]
fn kani_vram_and_latency_budgets_fail_closed() {
    let spec = FirstPartyWorkload::CalibreQwen4Director.spec();
    let vram: u64 = kani::any();
    let latency: u32 = kani::any();
    let verdict = evaluate_workload(
        spec,
        WorkloadSample {
            license_mode: LicenseMode::Commercial,
            has_attribution: false,
            peak_vram_bytes: vram,
            observed_latency_ms: latency,
            alloc_bytes: 0,
            freed_bytes: 0,
            alloc_count: 0,
            free_count: 0,
        },
    );
    if vram > spec.budget_vram_bytes || latency > spec.budget_latency_ms {
        assert!(matches!(verdict.status, WorkloadStatus::Fail(_)));
    } else {
        assert_eq!(verdict.status, WorkloadStatus::Pass);
    }
}

#[kani::proof]
fn kani_zero_leak_balance_detects_leak_and_overfree() {
    let spec = FirstPartyWorkload::StudioCudaOxide.spec();
    let alloc_b: u64 = kani::any();
    let freed_b: u64 = kani::any();
    let alloc_c: u64 = kani::any();
    let free_c: u64 = kani::any();
    let verdict = evaluate_workload(
        spec,
        WorkloadSample {
            license_mode: LicenseMode::Commercial,
            has_attribution: false,
            peak_vram_bytes: 0,
            observed_latency_ms: 0,
            alloc_bytes: alloc_b,
            freed_bytes: freed_b,
            alloc_count: alloc_c,
            free_count: free_c,
        },
    );
    if alloc_b != freed_b || alloc_c != free_c {
        assert!(matches!(verdict.status, WorkloadStatus::Fail(_)));
    } else {
        assert_eq!(verdict.status, WorkloadStatus::Pass);
        assert_eq!(verdict.byte_imbalance, 0);
        assert_eq!(verdict.alloc_imbalance, 0);
    }
}

#[kani::proof]
fn kani_ledger_pack_unpack_round_trip() {
    let p: u32 = kani::any::<u32>() & MAX_LEDGER_COUNT;
    let f: u32 = kani::any::<u32>() & MAX_LEDGER_COUNT;
    let s: bool = kani::any();
    let snap = unpack_ledger(pack_ledger(p, f, s));
    assert_eq!(snap.passed, p);
    assert_eq!(snap.failed, f);
    assert_eq!(snap.sealed, s);
}

#[kani::proof]
fn kani_omnivoice_never_passes_commercial() {
    let spec = FirstPartyWorkload::VoiceboxOmniVoice.spec();
    let verdict = evaluate_workload(
        spec,
        WorkloadSample {
            license_mode: LicenseMode::Commercial,
            has_attribution: kani::any(),
            peak_vram_bytes: kani::any(),
            observed_latency_ms: kani::any(),
            alloc_bytes: kani::any(),
            freed_bytes: kani::any(),
            alloc_count: kani::any(),
            free_count: kani::any(),
        },
    );
    assert_eq!(
        verdict.status,
        WorkloadStatus::Fail(ConformanceError::LicenseBlocked)
    );
}
