//! Assume-free Kani verification harnesses for `elynix-typed-audit`.

use crate::latch::{AUDIT_EPOCH_MASK, AUDIT_FAULT_BIT, pack_audit_latch, unpack_audit_latch};
use crate::{MAX_AUDIT_LSP_HEADERS, check_lsp_header_bounds, is_valid_json_rpc_numeric_id};

#[kani::proof]
fn kani_audit_latch_pack_unpack_round_trip() {
    let count: u32 = kani::any();
    let raw_epoch: u32 = kani::any();
    let epoch = raw_epoch & (AUDIT_EPOCH_MASK as u32);
    let faulted: bool = kani::any();
    let packed = pack_audit_latch(count, epoch, faulted);
    let (c2, e2, f2) = unpack_audit_latch(packed);
    assert_eq!(c2, count);
    assert_eq!(e2, epoch);
    assert_eq!(f2, faulted);
}

#[kani::proof]
fn kani_audit_latch_fault_bit_absorbing() {
    let word: u64 = kani::any();
    let latched = word | AUDIT_FAULT_BIT;
    let (_, _, faulted) = unpack_audit_latch(latched);
    assert!(faulted);
}

#[kani::proof]
fn kani_lsp_header_bounds_fail_closed() {
    let headers: usize = kani::any();
    let line_bytes: usize = kani::any();
    let ok = check_lsp_header_bounds(headers, line_bytes);
    if headers > MAX_AUDIT_LSP_HEADERS || line_bytes > crate::MAX_AUDIT_LSP_LINE_BYTES {
        assert!(!ok);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_json_rpc_id_rejects_empty_and_double_minus() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let pair = [b0, b1];
    if b0 == b'-' && b1 == b'-' {
        assert!(!is_valid_json_rpc_numeric_id(&pair));
    }
    assert!(!is_valid_json_rpc_numeric_id(&[]));
}
