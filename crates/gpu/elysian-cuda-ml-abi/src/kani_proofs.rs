//! Zero-`kani::assume` bounded model-checking proofs for `elysian-cuda-ml-abi`.

use crate::boundary::{
    ABI_FINALIZED_SHIFT, ABI_LEDGER_MAX, ABI_LIBRARY_COUNT, ElysianAbiStatus, MAX_ABI_ELEMENTS,
    MAX_ABI_PTR_BYTES, abi_ledger_step, library_soname_cstr, pack_abi_ledger, unpack_abi_ledger,
    validate_ptr_range,
};

#[kani::proof]
fn prove_validate_ptr_range_fail_closed() {
    let addr: usize = kani::any();
    let len: usize = kani::any();
    let elem_size = 4usize;
    let elem_align = 4usize;

    match validate_ptr_range(addr, len, elem_size, elem_align) {
        Ok(bytes) => {
            assert_ne!(addr, 0);
            assert!(addr.is_multiple_of(elem_align));
            assert!(len <= MAX_ABI_ELEMENTS);
            assert_eq!(bytes, len * elem_size);
            assert!(bytes <= MAX_ABI_PTR_BYTES);
            assert!(addr.checked_add(bytes).is_some());
        }
        Err(status) => {
            assert_ne!(status, ElysianAbiStatus::Ok);
        }
    }
}

#[kani::proof]
fn prove_soname_lookup_covers_all_8_libraries() {
    let lib_id: u32 = kani::any();
    let major: u32 = kani::any();
    match library_soname_cstr(lib_id, major) {
        Some(name) => {
            assert!((lib_id as usize) < ABI_LIBRARY_COUNT);
            assert!(major == 12 || major == 13);
            assert!(!name.is_empty());
        }
        None => {
            assert!((lib_id as usize) >= ABI_LIBRARY_COUNT || (major != 12 && major != 13));
        }
    }
}

#[kani::proof]
fn prove_abi_ledger_pack_unpack_and_step() {
    let ok = (kani::any::<u32>() as u64) & ABI_LEDGER_MAX;
    let err = (kani::any::<u32>() as u64) & ABI_LEDGER_MAX;
    let panics = (kani::any::<u32>() as u64) & ABI_LEDGER_MAX;
    let finalized: bool = kani::any();

    let packed = pack_abi_ledger(ok, err, panics, finalized);
    let snap = unpack_abi_ledger(packed);
    assert_eq!(snap.ok_calls, ok);
    assert_eq!(snap.err_calls, err);
    assert_eq!(snap.caught_panics, panics);
    assert_eq!(snap.finalized, u8::from(finalized));

    let lane = kani::any::<u8>() & 3;
    let fbit = 1u64 << ABI_FINALIZED_SHIFT;
    match abi_ledger_step(packed, lane) {
        None => {
            let full = match lane {
                0 => ok >= ABI_LEDGER_MAX,
                1 => err >= ABI_LEDGER_MAX,
                2 => panics >= ABI_LEDGER_MAX,
                _ => true,
            };
            assert!(finalized || lane > 2 || full);
        }
        Some(next) => {
            assert_eq!(packed & fbit, 0);
            assert_eq!(next & fbit, 0);
            assert_eq!(unpack_abi_ledger(next).total(), snap.total() + 1);
        }
    }
}
