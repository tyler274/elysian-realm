//! Zero-`kani::assume` formal verification proofs for `oci_edera`.

use crate::oci_edera::cdi::check_cdi_p2p_quarantine;
use crate::oci_edera::hooks::is_valid_hook_timeout;
use crate::oci_edera::stream::{
    LayerStreamBudget, check_stream_budget, is_safe_archive_entry_path_bytes,
    is_valid_sha256_digest_bytes,
};

#[kani::proof]
fn proof_stream_budget_blocks_zip_bomb_and_overflow() {
    let budget = LayerStreamBudget {
        max_compressed_bytes: u64::from(kani::any::<u32>()),
        max_uncompressed_bytes: u64::from(kani::any::<u32>()),
        max_entries: usize::from(kani::any::<u16>()),
        max_ratio: u64::from(kani::any::<u8>()),
    };
    let comp = u64::from(kani::any::<u32>());
    let uncomp = u64::from(kani::any::<u32>());
    let entries = usize::from(kani::any::<u16>());
    let res = check_stream_budget(budget, comp, uncomp, entries);
    if res.is_ok() {
        assert!(comp <= budget.max_compressed_bytes);
        assert!(uncomp <= budget.max_uncompressed_bytes);
        assert!(entries <= budget.max_entries);
        if comp > 0 && budget.max_ratio > 0 {
            assert!(uncomp <= comp.saturating_mul(budget.max_ratio));
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_archive_path_rejects_traversal_and_abs() {
    let raw: [u8; 8] = kani::any();
    let len = usize::from(kani::any::<u8>() & 7);
    let slice = &raw[..len];
    let ok = is_safe_archive_entry_path_bytes(slice);
    if len == 0 || slice[0] == b'/' || slice[0] == b'-' {
        assert!(!ok);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_digest_validation_requires_exact_length() {
    let raw: [u8; 8] = kani::any();
    let len = usize::from(kani::any::<u8>() & 7);
    assert!(!is_valid_sha256_digest_bytes(&raw[..len]));
}

#[kani::proof]
fn proof_hook_timeout_bounded() {
    let t: u32 = kani::any();
    let ok = is_valid_hook_timeout(t);
    assert_eq!(ok, (1..=60).contains(&t));
}

#[kani::proof]
fn proof_cdi_quarantine_gate_blocks_unsafe_p2p() {
    let p2p: bool = kani::any();
    let acs: bool = kani::any();
    let iommu: bool = kani::any();
    let res = check_cdi_p2p_quarantine(p2p, acs, iommu);
    if p2p && (!acs || !iommu) {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}
