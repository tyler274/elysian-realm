//! Zero-`kani::assume` bounded model-checking proofs for `elysian-onnx-cuda-conformance`.

use elysian_cuda_ecosystem::SuiteStatus;

use crate::catalog::{ORT_OPERATOR_COUNT, default_onnx_op_catalog};
use crate::ledger::{
    ORT_LEDGER_FINALIZED_SHIFT, ORT_LEDGER_MAX, ort_ledger_step, pack_ort_ledger, unpack_ort_ledger,
};

fn status_from_idx(idx: u8) -> SuiteStatus {
    match idx & 3 {
        0 => SuiteStatus::Fail,
        1 => SuiteStatus::Skipped,
        2 => SuiteStatus::Xfail,
        _ => SuiteStatus::Pass,
    }
}

#[kani::proof]
fn prove_onnx_op_catalog_complete_and_unique() {
    let catalog = default_onnx_op_catalog();
    assert_eq!(catalog.len(), ORT_OPERATOR_COUNT);
    let mut seen: u16 = 0;
    for spec in catalog {
        let idx = spec.kind.index();
        assert!(idx < ORT_OPERATOR_COUNT);
        let bit = 1u16 << idx;
        assert_eq!(seen & bit, 0);
        seen |= bit;
        assert!(spec.is_valid());
        assert!(!spec.kind.suite_id().is_empty());
    }
    assert_eq!(seen, (1u16 << ORT_OPERATOR_COUNT) - 1);
}

#[kani::proof]
fn prove_ort_ledger_pack_unpack_and_step() {
    let pass = (kani::any::<u16>() as u64) & ORT_LEDGER_MAX;
    let xfail = (kani::any::<u16>() as u64) & ORT_LEDGER_MAX;
    let fail = (kani::any::<u16>() as u64) & ORT_LEDGER_MAX;
    let skipped = (kani::any::<u16>() as u64) & ORT_LEDGER_MAX;
    let finalized: bool = kani::any();

    let packed = pack_ort_ledger(pass, xfail, fail, skipped, finalized);
    let snap = unpack_ort_ledger(packed);
    assert_eq!(snap.pass, pass);
    assert_eq!(snap.xfail, xfail);
    assert_eq!(snap.fail, fail);
    assert_eq!(snap.skipped, skipped);
    assert_eq!(snap.finalized, finalized);

    let status = status_from_idx(kani::any());
    let fbit = 1u64 << ORT_LEDGER_FINALIZED_SHIFT;
    match ort_ledger_step(packed, status) {
        None => {
            let full = match status {
                SuiteStatus::Pass => pass >= ORT_LEDGER_MAX,
                SuiteStatus::Xfail => xfail >= ORT_LEDGER_MAX,
                SuiteStatus::Fail => fail >= ORT_LEDGER_MAX,
                SuiteStatus::Skipped => skipped >= ORT_LEDGER_MAX,
            };
            assert!(finalized || full);
        }
        Some(next) => {
            assert_eq!(packed & fbit, 0);
            assert_eq!(next & fbit, 0);
            assert_eq!(unpack_ort_ledger(next).total(), snap.total() + 1);
        }
    }
}
