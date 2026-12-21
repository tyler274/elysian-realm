//! Zero-`kani::assume` formal verification proofs for `ctr::state`.

use crate::ctr::state::{CtrTab, can_delete_guard, compute_layout, step_index};
use crate::oci::ContainerState;

fn any_tab() -> CtrTab {
    match kani::any::<u8>() % 4 {
        0 => CtrTab::Containers,
        1 => CtrTab::Leases,
        2 => CtrTab::Gpus,
        _ => CtrTab::Spec,
    }
}

fn any_container_state() -> ContainerState {
    match kani::any::<u8>() % 6 {
        0 => ContainerState::Creating,
        1 => ContainerState::Created,
        2 => ContainerState::Running,
        3 => ContainerState::Paused,
        4 => ContainerState::Stopped,
        _ => ContainerState::Deleted,
    }
}

#[kani::proof]
fn proof_compute_layout_never_overflows() {
    let w: u16 = kani::any();
    let h: u16 = kani::any();
    let l = compute_layout(w, h);
    let total = u32::from(l.header_height) + u32::from(l.body_height) + u32::from(l.footer_height);
    assert!(total <= u32::from(h));
}

#[kani::proof]
fn proof_tab_cycle_and_step_index_bounded() {
    let tab = any_tab();
    assert_eq!(tab.next().prev(), tab);
    assert_eq!(tab.prev().next(), tab);
    assert!(tab.index() < CtrTab::ALL.len());

    let len: usize = kani::any();
    let cur: usize = kani::any();
    let down: bool = kani::any();
    let next = step_index(cur, len, down);
    if len == 0 {
        assert_eq!(next, 0);
    } else {
        assert!(next < len);
    }
}

#[kani::proof]
fn proof_delete_guard_blocks_active_or_held_resources() {
    let st = any_container_state();
    let leases: usize = kani::any();
    let gpus: usize = kani::any();
    let res = can_delete_guard(st, leases, gpus);
    if res.is_ok() {
        assert!(matches!(st, ContainerState::Stopped));
        assert_eq!(leases, 0);
        assert_eq!(gpus, 0);
    } else {
        assert!(!matches!(st, ContainerState::Stopped) || leases > 0 || gpus > 0);
    }
}
