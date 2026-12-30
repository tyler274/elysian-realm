// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Kani model-checking proofs (zero `kani::assume`) for
//! `elysian-pnr-route` (`DAB-1442`).

use crate::bvh::Aabb3D;
use crate::congestion::{
    AtomicCongestionCell, AtomicRouterLatch, ROUTER_LATCH_COMPLETE_BIT, ROUTER_LATCH_FAULT_BIT,
    ROUTER_LATCH_ITER_MASK, pack_congestion_word, pack_router_latch, unpack_congestion_word,
    unpack_router_latch,
};
use crate::graph::{GridCoord, MAX_GRID_DIM, NodeKind};

#[kani::proof]
fn kani_aabb_union_contains_both_and_overlap_symmetric() {
    let ax1: u32 = kani::any();
    let ay1: u32 = kani::any();
    let az1: u32 = kani::any();
    let bx1: u32 = kani::any();
    let by1: u32 = kani::any();
    let bz1: u32 = kani::any();

    let a = Aabb3D::point(GridCoord {
        x: ax1,
        y: ay1,
        z: az1,
    });
    let b = Aabb3D::point(GridCoord {
        x: bx1,
        y: by1,
        z: bz1,
    });
    let u = a.union(b);
    assert!(u.is_valid());
    assert!(u.contains(a.min));
    assert!(u.contains(b.min));
    assert_eq!(a.overlaps(b), b.overlaps(a));
    assert_eq!(a.overlaps(u), true);
    assert_eq!(b.overlaps(u), true);
}

#[kani::proof]
fn kani_grid_coord_manhattan_overflow_free() {
    let x1: u32 = kani::any();
    let y1: u32 = kani::any();
    let z1: u32 = kani::any();
    let x2: u32 = kani::any();
    let y2: u32 = kani::any();
    let z2: u32 = kani::any();

    let a = GridCoord {
        x: x1,
        y: y1,
        z: z1,
    };
    let b = GridCoord {
        x: x2,
        y: y2,
        z: z2,
    };
    let d1 = a.manhattan_distance(b);
    let d2 = b.manhattan_distance(a);
    assert_eq!(d1, d2);
    assert_eq!(a.manhattan_distance(a), 0);
    if a.is_valid() && b.is_valid() {
        assert!(d1 <= 3 * (MAX_GRID_DIM - 1));
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_congestion_cell_pack_unpack_bijection() {
    let hist: u32 = kani::any();
    let occ: u32 = kani::any();
    let packed = pack_congestion_word(hist, occ);
    let (h2, o2) = unpack_congestion_word(packed);
    assert_eq!(h2, hist);
    assert_eq!(o2, occ);

    let cell = AtomicCongestionCell::new(hist, occ);
    let max_occ: u32 = kani::any();
    let res = cell.try_increment_occupancy(max_occ);
    if occ < max_occ && occ < u32::MAX {
        assert_eq!(res, Ok(occ + 1));
        assert_eq!(cell.snapshot().history_q8, hist);
        assert_eq!(cell.snapshot().occupancy, occ + 1);
    } else {
        assert!(res.is_err());
        assert_eq!(cell.snapshot().occupancy, occ);
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_router_latch_fault_absorbing() {
    let iter: u64 = kani::any();
    let faulted: bool = kani::any();
    let completed: bool = kani::any();

    assert_eq!(ROUTER_LATCH_FAULT_BIT & ROUTER_LATCH_COMPLETE_BIT, 0);
    assert_eq!(ROUTER_LATCH_FAULT_BIT & ROUTER_LATCH_ITER_MASK, 0);
    assert_eq!(ROUTER_LATCH_COMPLETE_BIT & ROUTER_LATCH_ITER_MASK, 0);

    let word = pack_router_latch(faulted, completed, iter);
    let (f2, c2, i2) = unpack_router_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(c2, completed);
    assert_eq!(i2, iter & ROUTER_LATCH_ITER_MASK);

    let latch = AtomicRouterLatch::new(iter);
    let _ = latch.trip_fault();
    assert!(latch.snapshot().faulted);
    assert!(latch.try_advance_iteration().is_none());
    assert!(!latch.try_mark_complete());
}

#[kani::proof]
fn kani_node_kind_clock_isolation() {
    let tag: u8 = kani::any();
    let kind = match tag % 7 {
        0 => NodeKind::LogicPin,
        1 => NodeKind::SwitchBox,
        2 => NodeKind::WireX,
        3 => NodeKind::WireY,
        4 => NodeKind::WireDiag,
        5 => NodeKind::ClockSpine,
        _ => NodeKind::ClockLeaf,
    };
    let expected = matches!(tag % 7, 5 | 6);
    assert_eq!(kind.is_clock_resource(), expected);
}
