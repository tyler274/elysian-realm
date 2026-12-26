//! Bounded Kani CBMC verification harnesses for `elysian-pnr-dfx` (zero `kani::assume`).

use alloc::vec;

use crate::floorplan::{
    DeviceFloorplan, FrameOwner, FrameSpan, PartitionSpec, Rect, SiteQuota, classify_frame_owner,
    is_frame_aligned, is_on_rect_perimeter, rects_overlap, spans_overlap,
};
use crate::pploc::{BoundaryEdge, matches_boundary_edge};
use crate::state::{
    DfxPhase, DfxStateSnapshot, MAX_DFX_EPOCH, is_legal_dfx_transition, pack_dfx_state,
    unpack_dfx_state,
};
use crate::static_lock::is_frame_write_permitted;

#[kani::proof]
fn verify_rect_overlap_symmetric() {
    let ax0: u32 = kani::any();
    let ay0: u32 = kani::any();
    let ax1: u32 = kani::any();
    let ay1: u32 = kani::any();
    let bx0: u32 = kani::any();
    let by0: u32 = kani::any();
    let bx1: u32 = kani::any();
    let by1: u32 = kani::any();

    assert_eq!(
        rects_overlap(ax0, ay0, ax1, ay1, bx0, by0, bx1, by1),
        rects_overlap(bx0, by0, bx1, by1, ax0, ay0, ax1, ay1)
    );
}

#[kani::proof]
fn verify_frame_span_overlap_symmetric_and_aligned() {
    let a_base: u32 = kani::any();
    let a_len: u32 = kani::any();
    let b_base: u32 = kani::any();
    let b_len: u32 = kani::any();
    let shift: u8 = kani::any();
    let align: u32 = if shift == 0 { 0 } else { 1u32 << (shift & 7) };

    assert_eq!(
        spans_overlap(a_base, a_len, b_base, b_len),
        spans_overlap(b_base, b_len, a_base, a_len)
    );
    if is_frame_aligned(a_base, a_len, align) {
        assert!(align > 0 && a_len > 0);
        assert!(a_base.checked_add(a_len).is_some());
        assert_eq!(a_base & (align - 1), 0);
        assert_eq!(a_len & (align - 1), 0);
    }
}

#[kani::proof]
fn verify_static_frame_never_writable() {
    let frame: u32 = kani::any();
    let target_pid: u32 = kani::any();
    let decoupled: bool = kani::any();

    let fp = DeviceFloorplan {
        grid: Rect {
            x0: 0,
            y0: 0,
            x1: 31,
            y1: 31,
        },
        total_frames: 64,
        frame_align: 8,
        static_frames: FrameSpan { base: 0, len: 16 },
        partitions: vec![
            PartitionSpec {
                id: 1,
                region: Rect {
                    x0: 4,
                    y0: 4,
                    x1: 11,
                    y1: 11,
                },
                frames: FrameSpan { base: 16, len: 16 },
                clock_region: 0,
                quota: SiteQuota {
                    luts: 64,
                    ffs: 64,
                    brams: 4,
                    dsps: 2,
                },
            },
            PartitionSpec {
                id: 2,
                region: Rect {
                    x0: 16,
                    y0: 16,
                    x1: 23,
                    y1: 23,
                },
                frames: FrameSpan { base: 32, len: 16 },
                clock_region: 1,
                quota: SiteQuota {
                    luts: 64,
                    ffs: 64,
                    brams: 4,
                    dsps: 2,
                },
            },
        ],
    };

    let permitted = is_frame_write_permitted(&fp, target_pid, decoupled, frame);
    if frame < 16 {
        assert_eq!(classify_frame_owner(&fp, frame), FrameOwner::Static);
        assert!(!permitted);
    }
    if !decoupled || frame >= 64 {
        assert!(!permitted);
    }
    if permitted {
        assert_eq!(
            classify_frame_owner(&fp, frame),
            FrameOwner::Partition(target_pid)
        );
        assert!(frame >= 16 && frame < 48);
    }
}

#[kani::proof]
fn verify_dfx_transition_safety_and_fault_containment() {
    let from_raw: u8 = kani::any();
    let to_raw: u8 = kani::any();
    let from_dec: bool = kani::any();
    let to_dec: bool = kani::any();
    let from_epoch: u64 = kani::any();
    let to_epoch: u64 = kani::any();

    if let (Some(from_phase), Some(to_phase)) =
        (DfxPhase::from_u8(from_raw), DfxPhase::from_u8(to_raw))
    {
        let from = DfxStateSnapshot {
            phase: from_phase,
            decoupled: from_dec,
            epoch: from_epoch,
        };
        let to = DfxStateSnapshot {
            phase: to_phase,
            decoupled: to_dec,
            epoch: to_epoch,
        };
        if is_legal_dfx_transition(from, to) {
            assert!(to.epoch <= MAX_DFX_EPOCH);
            assert!(to.epoch >= from.epoch);
            match to.phase {
                DfxPhase::Active => {
                    assert_eq!(from.phase, DfxPhase::Committing);
                    assert!(!to.decoupled);
                    assert_eq!(to.epoch, from.epoch + 1);
                }
                DfxPhase::Isolating
                | DfxPhase::Reconfiguring
                | DfxPhase::Committing
                | DfxPhase::Faulted => {
                    assert!(to.decoupled);
                    assert_eq!(to.epoch, from.epoch);
                }
            }
        }
    }
}

#[kani::proof]
fn verify_packed_state_roundtrip() {
    let raw: u8 = kani::any();
    let decoupled: bool = kani::any();
    let epoch: u64 = kani::any();

    if let Some(phase) = DfxPhase::from_u8(raw) {
        if let Some(word) = pack_dfx_state(phase, decoupled, epoch) {
            let unpacked = unpack_dfx_state(word).unwrap();
            assert_eq!(unpacked.phase, phase);
            assert_eq!(unpacked.decoupled, decoupled);
            assert_eq!(unpacked.epoch, epoch);
        } else {
            assert!(epoch > MAX_DFX_EPOCH);
        }
    }
}

#[kani::proof]
fn verify_pploc_edge_implies_perimeter() {
    let x0: u32 = kani::any();
    let y0: u32 = kani::any();
    let x1: u32 = kani::any();
    let y1: u32 = kani::any();
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let edge_id: u8 = kani::any();

    let edge = match edge_id & 3 {
        0 => BoundaryEdge::North,
        1 => BoundaryEdge::South,
        2 => BoundaryEdge::East,
        _ => BoundaryEdge::West,
    };

    if matches_boundary_edge(x0, y0, x1, y1, x, y, edge) {
        assert!(is_on_rect_perimeter(x0, y0, x1, y1, x, y));
    }
}
