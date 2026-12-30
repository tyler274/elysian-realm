// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assume Kani bounded model-checking harnesses for `elysian-m34-audit`.

use crate::m34::control_plane::{MIN_SSH_PORT, is_l1_control_plane_safe};
use crate::m34::denylist_bypass::{
    DENIED_PCI_980_PRO, DENIED_PCI_990_PRO, SAMSUNG_VENDOR_ID, is_dual_hop_device_allowed,
};
use crate::m34::latch::{M34_SEALED_CLEAN_BIT, M34_VIOLATION_TRIPPED_BIT};
use crate::m34::viommu_escape::{
    IOVA_MAX_ADDR, is_iova_escape_free, is_restore_gate_complete, is_revocation_order_valid,
};

#[kani::proof]
fn kani_denylist_never_allows_samsung_or_protected() {
    let device: u16 = kani::any();
    let is_rpool: bool = kani::any();
    let is_boot: bool = kani::any();
    let sym: bool = kani::any();
    let opt_in: bool = kani::any();
    let grp: bool = kani::any();
    if device == DENIED_PCI_980_PRO || device == DENIED_PCI_990_PRO {
        assert!(!is_dual_hop_device_allowed(
            SAMSUNG_VENDOR_ID,
            device,
            is_rpool,
            is_boot,
            sym,
            opt_in,
            grp
        ));
    }
    if is_rpool || is_boot || sym {
        assert!(!is_dual_hop_device_allowed(
            0x10de, 0x2684, is_rpool, is_boot, sym, opt_in, grp
        ));
    }
}

#[kani::proof]
fn kani_iova_bounds_never_overflow() {
    let iova: u64 = kani::any();
    let len: u64 = kani::any();
    if is_iova_escape_free(iova, len) {
        assert!(len > 0);
        assert!(iova.checked_add(len).is_some());
        if let Some(end) = iova.checked_add(len) {
            assert!(end <= IOVA_MAX_ADDR);
        }
    }
}

#[kani::proof]
fn kani_restore_requires_all_gates_and_order() {
    let l2q: bool = kani::any();
    let l2i: bool = kani::any();
    let l1q: bool = kani::any();
    let l1i: bool = kani::any();
    let flr: bool = kani::any();
    let faulted: bool = kani::any();
    if is_restore_gate_complete(l2q, l2i, l1q, l1i, flr, faulted) {
        assert!(!faulted && l2q && l2i && l1q && l1i && flr);
        assert!(is_revocation_order_valid(l2q, l2i, l1q, l1i));
    }
}

#[kani::proof]
fn kani_control_plane_and_latch_invariants() {
    let ds: bool = kani::any();
    let cache: bool = kani::any();
    let loop_only: bool = kani::any();
    let pw: bool = kani::any();
    let port: u16 = kani::any();
    let ed: bool = kani::any();
    if is_l1_control_plane_safe(ds, cache, loop_only, pw, port, ed) {
        assert!(ds && cache && loop_only && !pw && port >= MIN_SSH_PORT && ed);
    }
    assert_eq!(M34_SEALED_CLEAN_BIT & M34_VIOLATION_TRIPPED_BIT, 0);
}
