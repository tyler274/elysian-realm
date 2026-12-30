//! Bounded zero-`kani::assume` Kani verification harnesses for `elysian-systemd-client`.

use crate::journal::JournalPriority;
use crate::latch::{CLIENT_EPOCH_MASK, CLIENT_FAULT_BIT, pack_client_state, unpack_client_state};
use crate::listen::{MAX_LISTEN_FDS, SD_LISTEN_FDS_START};

#[kani::proof]
fn kani_client_state_pack_unpack_round_trip() {
    let handles: u32 = kani::any();
    let epoch: u32 = kani::any();
    let faulted: bool = kani::any();
    let raw = pack_client_state(handles, epoch, faulted);
    let (h2, e2, f2) = unpack_client_state(raw);
    assert_eq!(h2, handles);
    assert_eq!(e2, epoch & CLIENT_EPOCH_MASK);
    assert_eq!(f2, faulted);
}

#[kani::proof]
fn kani_client_state_fault_absorbing() {
    let raw: u64 = kani::any();
    let (_, _, faulted) = unpack_client_state(raw | CLIENT_FAULT_BIT);
    assert!(faulted);
}

#[kani::proof]
fn kani_journal_priority_range_exact() {
    let p: i32 = kani::any();
    let parsed = JournalPriority::from_i32(p);
    assert_eq!(parsed.is_some(), (0..=7).contains(&p));
}

#[kani::proof]
fn kani_listen_fd_slot_never_overflows() {
    let idx: usize = kani::any();
    if idx < MAX_LISTEN_FDS {
        let fd = SD_LISTEN_FDS_START.checked_add(idx as i32);
        assert!(fd.is_some());
        assert!(fd.unwrap() >= SD_LISTEN_FDS_START);
    }
}
