//! Integration tests for `elysian-pnr-dfx`.

use elysian_pnr_dfx::{
    AtomicDfxPartitionState, BoundaryEdge, CellId, DeviceFloorplan, DfxPhase, DfxStateSnapshot,
    FloorplanError, FrameAddr, FrameOwner, FrameSpan, LockOwner, LockedRoutePip, PartitionSpec,
    PipId, PlacedCell, PplocDirection, PplocError, PplocPin, Rect, SiteQuota, StaticLockError,
    StaticLockTable, classify_frame_owner, is_frame_write_permitted, is_legal_dfx_transition,
    pack_dfx_state, unpack_dfx_state, validate_floorplan, validate_pploc_pins,
};

fn sample_floorplan() -> DeviceFloorplan {
    DeviceFloorplan {
        grid: Rect {
            x0: 0,
            y0: 0,
            x1: 63,
            y1: 63,
        },
        total_frames: 64,
        frame_align: 8,
        static_frames: FrameSpan { base: 0, len: 16 },
        partitions: vec![
            PartitionSpec {
                id: 1,
                region: Rect {
                    x0: 8,
                    y0: 8,
                    x1: 23,
                    y1: 23,
                },
                frames: FrameSpan { base: 16, len: 16 },
                clock_region: 0,
                quota: SiteQuota {
                    luts: 256,
                    ffs: 256,
                    brams: 8,
                    dsps: 4,
                },
            },
            PartitionSpec {
                id: 2,
                region: Rect {
                    x0: 32,
                    y0: 8,
                    x1: 47,
                    y1: 23,
                },
                frames: FrameSpan { base: 32, len: 16 },
                clock_region: 1,
                quota: SiteQuota {
                    luts: 256,
                    ffs: 256,
                    brams: 8,
                    dsps: 4,
                },
            },
        ],
    }
}

fn sample_table() -> StaticLockTable {
    let fp = sample_floorplan();
    let cells = vec![
        PlacedCell {
            id: CellId(1),
            owner: LockOwner::Static,
            x: 0,
            y: 0,
            site_type: 1,
        },
        PlacedCell {
            id: CellId(2),
            owner: LockOwner::Partition(1),
            x: 10,
            y: 10,
            site_type: 1,
        },
        PlacedCell {
            id: CellId(3),
            owner: LockOwner::Partition(2),
            x: 34,
            y: 10,
            site_type: 1,
        },
    ];
    let pips = vec![
        LockedRoutePip {
            id: PipId(1),
            owner: LockOwner::Static,
            net_id: 100,
        },
        LockedRoutePip {
            id: PipId(2),
            owner: LockOwner::Partition(1),
            net_id: 200,
        },
        LockedRoutePip {
            id: PipId(3),
            owner: LockOwner::Partition(2),
            net_id: 300,
        },
    ];
    let frames: Vec<u32> = (0..64u32).map(|i| 0xA000_0000 ^ i).collect();
    StaticLockTable::new(fp, cells, pips, frames).unwrap()
}

#[test]
fn floorplan_accepts_disjoint_aligned_partitions() {
    let fp = sample_floorplan();
    assert_eq!(validate_floorplan(&fp), Ok(()));
    assert_eq!(classify_frame_owner(&fp, 0), FrameOwner::Static);
    assert_eq!(classify_frame_owner(&fp, 15), FrameOwner::Static);
    assert_eq!(classify_frame_owner(&fp, 16), FrameOwner::Partition(1));
    assert_eq!(classify_frame_owner(&fp, 32), FrameOwner::Partition(2));
    assert_eq!(classify_frame_owner(&fp, 63), FrameOwner::Unassigned);
}

#[test]
fn floorplan_rejects_static_and_rp_overlaps_and_misalignment() {
    let mut fp = sample_floorplan();
    fp.partitions[0].frames = FrameSpan { base: 8, len: 16 };
    assert_eq!(
        validate_floorplan(&fp),
        Err(FloorplanError::OverlapsStaticFrames(1))
    );

    let mut fp2 = sample_floorplan();
    fp2.partitions[1].region = Rect {
        x0: 20,
        y0: 8,
        x1: 35,
        y1: 23,
    };
    assert_eq!(
        validate_floorplan(&fp2),
        Err(FloorplanError::OverlapsPartition(1, 2))
    );

    let mut fp3 = sample_floorplan();
    fp3.partitions[1].frames = FrameSpan { base: 24, len: 16 };
    assert_eq!(
        validate_floorplan(&fp3),
        Err(FloorplanError::OverlapsPartition(1, 2))
    );

    let mut fp4 = sample_floorplan();
    fp4.partitions[0].frames = FrameSpan { base: 18, len: 8 };
    assert_eq!(
        validate_floorplan(&fp4),
        Err(FloorplanError::MisalignedFrameSpan)
    );
}

#[test]
fn static_lock_blocks_static_and_foreign_mutations() {
    let mut tbl = sample_table();
    let baseline = tbl.static_frame_checksum();
    let mut tx = tbl.begin_reconfig(1, 0).unwrap();

    // Static and foreign cells cannot move.
    assert_eq!(
        tbl.apply_cell_move(&mut tx, CellId(1), 1, 1, 1),
        Err(StaticLockError::StaticCellImmutable(1))
    );
    assert_eq!(
        tbl.apply_cell_move(&mut tx, CellId(3), 35, 10, 1),
        Err(StaticLockError::ForeignPartitionCell(3))
    );
    // Out-of-bounds and wrong site type rejected.
    assert_eq!(
        tbl.apply_cell_move(&mut tx, CellId(2), 5, 5, 1),
        Err(StaticLockError::MoveOutOfPartitionBounds)
    );
    assert_eq!(
        tbl.apply_cell_move(&mut tx, CellId(2), 12, 12, 2),
        Err(StaticLockError::SiteTypeMismatch)
    );
    // Static and foreign PIPs cannot change.
    assert_eq!(
        tbl.apply_pip_edit(&mut tx, PipId(1), 999),
        Err(StaticLockError::StaticPipImmutable(1))
    );
    assert_eq!(
        tbl.apply_pip_edit(&mut tx, PipId(3), 999),
        Err(StaticLockError::ForeignPartitionPip(3))
    );
    // Static, foreign, and unassigned frames cannot be written.
    assert_eq!(
        tbl.apply_frame_write(&mut tx, FrameAddr(0), 0xDEAD_BEEF),
        Err(StaticLockError::StaticFrameImmutable(0))
    );
    assert_eq!(
        tbl.apply_frame_write(&mut tx, FrameAddr(32), 0xDEAD_BEEF),
        Err(StaticLockError::FrameOwnerViolation(32))
    );
    assert_eq!(
        tbl.apply_frame_write(&mut tx, FrameAddr(50), 0xDEAD_BEEF),
        Err(StaticLockError::FrameOwnerViolation(50))
    );

    // Owned operations succeed.
    tbl.apply_cell_move(&mut tx, CellId(2), 12, 14, 1).unwrap();
    tbl.apply_pip_edit(&mut tx, PipId(2), 202).unwrap();
    tbl.apply_frame_write(&mut tx, FrameAddr(20), 0x1234_5678)
        .unwrap();

    let receipt = tbl.commit_reconfig(tx).unwrap();
    assert!(receipt.committed);
    assert_eq!(receipt.new_epoch, 1);
    assert_eq!(receipt.committed_writes, 3);
    assert_eq!(receipt.verified_static_checksum, baseline);
    assert_eq!(tbl.read_frame(FrameAddr(20)), Some(0x1234_5678));
    assert_eq!(tbl.read_frame(FrameAddr(0)), Some(0xA000_0000));
    assert_eq!(tbl.read_frame(FrameAddr(32)), Some(0xA000_0000 ^ 32));
}

#[test]
fn static_lock_rollback_restores_partition_without_touching_static() {
    let mut tbl = sample_table();
    let baseline = tbl.static_frame_checksum();
    let orig_frame = tbl.read_frame(FrameAddr(16)).unwrap();

    let mut tx = tbl.begin_reconfig(1, 0).unwrap();
    tbl.apply_cell_move(&mut tx, CellId(2), 15, 15, 1).unwrap();
    tbl.apply_pip_edit(&mut tx, PipId(2), 777).unwrap();
    tbl.apply_frame_write(&mut tx, FrameAddr(16), 0xCAFE_BABE)
        .unwrap();

    let receipt = tbl.rollback_reconfig(tx).unwrap();
    assert!(!receipt.committed);
    assert_eq!(receipt.committed_writes, 0);
    assert_eq!(receipt.verified_static_checksum, baseline);
    assert_eq!(tbl.cell(CellId(2)).unwrap().x, 10);
    assert_eq!(tbl.pip(PipId(2)).unwrap().net_id, 200);
    assert_eq!(tbl.read_frame(FrameAddr(16)), Some(orig_frame));
}

#[test]
fn frame_write_requires_decoupler() {
    let fp = sample_floorplan();
    assert!(!is_frame_write_permitted(&fp, 1, false, 16));
    assert!(is_frame_write_permitted(&fp, 1, true, 16));
    assert!(!is_frame_write_permitted(&fp, 1, true, 0));
    assert!(!is_frame_write_permitted(&fp, 1, true, 32));
    assert!(!is_frame_write_permitted(&fp, 1, true, 64));
}

#[test]
fn pploc_routing_enforces_perimeter_edge_uniqueness_and_decoupler() {
    let fp = sample_floorplan();
    let valid_pins = vec![
        PplocPin {
            id: 2,
            partition_id: 1,
            direction: PplocDirection::RpToStatic,
            x: 23,
            y: 12,
            net_id: 11,
            has_decoupler: true,
            boundary_edge: BoundaryEdge::East,
        },
        PplocPin {
            id: 1,
            partition_id: 1,
            direction: PplocDirection::StaticToRp,
            x: 8,
            y: 10,
            net_id: 10,
            has_decoupler: false,
            boundary_edge: BoundaryEdge::West,
        },
    ];
    let routes = validate_pploc_pins(&fp, &valid_pins).unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].boundary_edge, BoundaryEdge::East);
    assert!(routes[0].decoupler_required);
    assert_eq!(routes[1].boundary_edge, BoundaryEdge::West);
    assert!(!routes[1].decoupler_required);

    let mut no_dec = valid_pins.clone();
    no_dec[0].has_decoupler = false;
    assert_eq!(
        validate_pploc_pins(&fp, &no_dec),
        Err(PplocError::MissingDecoupler(2))
    );

    let mut interior = valid_pins.clone();
    interior[1].x = 12;
    assert_eq!(
        validate_pploc_pins(&fp, &interior),
        Err(PplocError::NotOnPerimeter(1))
    );

    let mut bidir = valid_pins.clone();
    bidir[1].direction = PplocDirection::Bidirectional;
    assert_eq!(
        validate_pploc_pins(&fp, &bidir),
        Err(PplocError::BidirectionalDisallowed(1))
    );

    let mut bad_edge = valid_pins.clone();
    bad_edge[1].boundary_edge = BoundaryEdge::North;
    assert_eq!(
        validate_pploc_pins(&fp, &bad_edge),
        Err(PplocError::EdgeMismatch(1))
    );
}

#[test]
fn atomic_dfx_state_transitions_and_packing() {
    let word = pack_dfx_state(DfxPhase::Reconfiguring, true, 42).unwrap();
    let snap = unpack_dfx_state(word).unwrap();
    assert_eq!(snap.phase, DfxPhase::Reconfiguring);
    assert!(snap.decoupled);
    assert_eq!(snap.epoch, 42);
    assert_eq!(unpack_dfx_state(0xFF), None);

    let latch = AtomicDfxPartitionState::new();
    let s0 = latch.load().unwrap();
    let s_bad = DfxStateSnapshot {
        phase: DfxPhase::Reconfiguring,
        decoupled: false,
        epoch: 0,
    };
    assert!(!is_legal_dfx_transition(s0, s_bad));
    assert!(latch.try_transition(s0, s_bad).is_err());

    let s1 = DfxStateSnapshot {
        phase: DfxPhase::Isolating,
        decoupled: true,
        epoch: 0,
    };
    let s2 = DfxStateSnapshot {
        phase: DfxPhase::Reconfiguring,
        decoupled: true,
        epoch: 0,
    };
    let s_fault = DfxStateSnapshot {
        phase: DfxPhase::Faulted,
        decoupled: true,
        epoch: 0,
    };
    let s_jump = DfxStateSnapshot {
        phase: DfxPhase::Active,
        decoupled: false,
        epoch: 1,
    };
    latch.try_transition(s0, s1).unwrap();
    latch.try_transition(s1, s2).unwrap();
    latch.try_transition(s2, s_fault).unwrap();
    assert!(latch.try_transition(s_fault, s_jump).is_err());
    latch.try_transition(s_fault, s1).unwrap();
}
