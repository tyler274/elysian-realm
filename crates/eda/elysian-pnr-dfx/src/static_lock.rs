//! Static-locking incremental P&R engine and frame-isolation guard.

use alloc::vec::Vec;

use crate::floorplan::{DeviceFloorplan, FrameOwner, classify_frame_owner, validate_floorplan};

/// Identifier for a placed fabric cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CellId(pub u32);

/// Identifier for a routed programmable interconnect point (PIP).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PipId(pub u32);

/// Configuration frame address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FrameAddr(pub u32);

/// Ownership class for a cell or PIP inside the static-lock table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOwner {
    /// Immutable static shell resource (locked across all RP operations).
    Static,
    /// Resource owned by one specific reconfigurable partition.
    Partition(u32),
}

/// One placed cell tracked by the static-lock table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedCell {
    /// Unique cell identifier.
    pub id: CellId,
    /// Immutable static or owning RP tag.
    pub owner: LockOwner,
    /// Current fabric X coordinate.
    pub x: u32,
    /// Current fabric Y coordinate.
    pub y: u32,
    /// Fabric site-type tag (must match on incremental moves).
    pub site_type: u16,
}

/// One routed PIP tracked by the static-lock table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedRoutePip {
    /// Unique PIP identifier.
    pub id: PipId,
    /// Immutable static or owning RP tag.
    pub owner: LockOwner,
    /// Logical net currently using this PIP.
    pub net_id: u32,
}

/// Errors returned by static-locking incremental P&R operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticLockError {
    /// Underlying device floorplan failed validation.
    InvalidFloorplan,
    /// Unknown partition identifier.
    UnknownPartition(u32),
    /// Caller presented a stale or mismatched lock epoch.
    EpochMismatch,
    /// Attempted to move an immutable static cell.
    StaticCellImmutable(u32),
    /// Attempted to move a cell owned by another partition.
    ForeignPartitionCell(u32),
    /// Cell identifier does not exist.
    UnknownCell(u32),
    /// Proposed move lands outside the target partition rectangle.
    MoveOutOfPartitionBounds,
    /// Proposed move changes site type.
    SiteTypeMismatch,
    /// Proposed destination tile is already occupied by another cell.
    SiteOccupied,
    /// Attempted to mutate an immutable static PIP.
    StaticPipImmutable(u32),
    /// Attempted to mutate a PIP owned by another partition.
    ForeignPartitionPip(u32),
    /// PIP identifier does not exist.
    UnknownPip(u32),
    /// Frame write attempted while partition decoupler is not asserted.
    PartitionNotIsolated,
    /// Attempted to write a frame inside the immutable static shell.
    StaticFrameImmutable(u32),
    /// Attempted to write an unassigned or foreign-partition frame.
    FrameOwnerViolation(u32),
    /// Frame address is outside `[0, total_frames)`.
    FrameOutOfRange(u32),
    /// Static frame checksum drifted during reconfiguration (fail-closed).
    StaticChecksumDrift,
    /// Duplicate cell or PIP ID supplied at table construction.
    DuplicateResourceId,
}

/// Returns `true` iff a frame write to `frame_addr` by `target_partition` is
/// permitted under `fp` with the given `decoupler_asserted` state.
#[must_use]
pub fn is_frame_write_permitted(
    fp: &DeviceFloorplan,
    target_partition: u32,
    decoupler_asserted: bool,
    frame_addr: u32,
) -> bool {
    if !decoupler_asserted || frame_addr >= fp.total_frames {
        return false;
    }
    matches!(
        classify_frame_owner(fp, frame_addr),
        FrameOwner::Partition(id) if id == target_partition
    )
}

/// Active reconfiguration transaction capturing rollback state and baseline
/// static frame checksum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconfigTx {
    /// Target partition ID being incrementally reconfigured.
    pub partition_id: u32,
    /// Lock epoch active when the transaction began.
    pub base_epoch: u64,
    /// Whether hardware decouplers are asserted for this transaction.
    pub decoupler_asserted: bool,
    /// FNV-1a digest over all static frames recorded before mutation.
    pub static_baseline_checksum: u64,
    /// Number of accepted mutations applied in this transaction.
    pub accepted_writes: u64,
    prior_cells: Vec<PlacedCell>,
    prior_pips: Vec<LockedRoutePip>,
    prior_frames: Vec<(u32, u32)>,
}

/// Receipt emitted upon commit or rollback of a reconfiguration transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconfigReceipt {
    /// Target partition ID.
    pub partition_id: u32,
    /// Resulting lock table epoch.
    pub new_epoch: u64,
    /// Number of mutations committed (`0` when rolled back).
    pub committed_writes: u64,
    /// `true` if committed, `false` if rolled back.
    pub committed: bool,
    /// Static frame checksum verified at completion.
    pub verified_static_checksum: u64,
}

/// Static-locking incremental P&R table enforcing zero static and cross-RP
/// mutation across reconfiguration transactions.
#[derive(Clone, Debug)]
pub struct StaticLockTable {
    floorplan: DeviceFloorplan,
    cells: Vec<PlacedCell>,
    pips: Vec<LockedRoutePip>,
    frames: Vec<u32>,
    epoch: u64,
}

impl StaticLockTable {
    /// Constructs a validated static-lock table from a floorplan, initial
    /// cells, routed PIPs, and frame image.
    pub fn new(
        floorplan: DeviceFloorplan,
        cells: Vec<PlacedCell>,
        pips: Vec<LockedRoutePip>,
        frames: Vec<u32>,
    ) -> Result<Self, StaticLockError> {
        validate_floorplan(&floorplan).map_err(|_| StaticLockError::InvalidFloorplan)?;
        if frames.len() != floorplan.total_frames as usize {
            return Err(StaticLockError::FrameOutOfRange(frames.len() as u32));
        }

        for (i, c) in cells.iter().enumerate() {
            if c.owner != LockOwner::Static {
                let LockOwner::Partition(pid) = c.owner else {
                    unreachable!()
                };
                let Some(part) = floorplan.partitions.iter().find(|p| p.id == pid) else {
                    return Err(StaticLockError::UnknownPartition(pid));
                };
                if !part.region.contains_point(c.x, c.y) {
                    return Err(StaticLockError::MoveOutOfPartitionBounds);
                }
            }
            for prev in &cells[..i] {
                if prev.id == c.id {
                    return Err(StaticLockError::DuplicateResourceId);
                }
                if prev.x == c.x && prev.y == c.y {
                    return Err(StaticLockError::SiteOccupied);
                }
            }
        }

        for (i, pip) in pips.iter().enumerate() {
            if let LockOwner::Partition(pid) = pip.owner
                && !floorplan.partitions.iter().any(|p| p.id == pid)
            {
                return Err(StaticLockError::UnknownPartition(pid));
            }
            for prev in &pips[..i] {
                if prev.id == pip.id {
                    return Err(StaticLockError::DuplicateResourceId);
                }
            }
        }

        Ok(Self {
            floorplan,
            cells,
            pips,
            frames,
            epoch: 0,
        })
    }

    /// Returns the current monotonic lock epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Reads the current value of one configuration frame word.
    #[must_use]
    pub fn read_frame(&self, addr: FrameAddr) -> Option<u32> {
        self.frames.get(addr.0 as usize).copied()
    }

    /// Looks up a cell by identifier.
    #[must_use]
    pub fn cell(&self, id: CellId) -> Option<PlacedCell> {
        self.cells.iter().copied().find(|c| c.id == id)
    }

    /// Looks up a PIP by identifier.
    #[must_use]
    pub fn pip(&self, id: PipId) -> Option<LockedRoutePip> {
        self.pips.iter().copied().find(|p| p.id == id)
    }

    /// Computes a deterministic FNV-1a 64-bit checksum over all static frames.
    #[must_use]
    pub fn static_frame_checksum(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let start = self.floorplan.static_frames.base as usize;
        let end = start.saturating_add(self.floorplan.static_frames.len as usize);
        let slice = self.frames.get(start..end).unwrap_or(&[]);
        for word in slice {
            for b in word.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        h
    }

    /// Begins an isolated incremental reconfiguration transaction for `partition_id`.
    pub fn begin_reconfig(
        &self,
        partition_id: u32,
        expected_epoch: u64,
    ) -> Result<ReconfigTx, StaticLockError> {
        if expected_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        let Some(part) = self
            .floorplan
            .partitions
            .iter()
            .find(|p| p.id == partition_id)
        else {
            return Err(StaticLockError::UnknownPartition(partition_id));
        };

        let prior_cells = self
            .cells
            .iter()
            .copied()
            .filter(|c| c.owner == LockOwner::Partition(partition_id))
            .collect();
        let prior_pips = self
            .pips
            .iter()
            .copied()
            .filter(|p| p.owner == LockOwner::Partition(partition_id))
            .collect();
        let start = part.frames.base as usize;
        let end = start.saturating_add(part.frames.len as usize);
        let mut prior_frames = Vec::new();
        if let Some(slice) = self.frames.get(start..end) {
            prior_frames.reserve(slice.len());
            for (offset, val) in slice.iter().enumerate() {
                prior_frames.push((part.frames.base + offset as u32, *val));
            }
        }

        Ok(ReconfigTx {
            partition_id,
            base_epoch: self.epoch,
            decoupler_asserted: true,
            static_baseline_checksum: self.static_frame_checksum(),
            accepted_writes: 0,
            prior_cells,
            prior_pips,
            prior_frames,
        })
    }

    /// Moves a cell owned by `tx.partition_id` to `(new_x, new_y)` within the RP.
    pub fn apply_cell_move(
        &mut self,
        tx: &mut ReconfigTx,
        cell_id: CellId,
        new_x: u32,
        new_y: u32,
        site_type: u16,
    ) -> Result<(), StaticLockError> {
        if tx.base_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        if !tx.decoupler_asserted {
            return Err(StaticLockError::PartitionNotIsolated);
        }
        let Some(part) = self
            .floorplan
            .partitions
            .iter()
            .find(|p| p.id == tx.partition_id)
        else {
            return Err(StaticLockError::UnknownPartition(tx.partition_id));
        };
        let Some(idx) = self.cells.iter().position(|c| c.id == cell_id) else {
            return Err(StaticLockError::UnknownCell(cell_id.0));
        };
        let target = self.cells[idx];
        match target.owner {
            LockOwner::Static => return Err(StaticLockError::StaticCellImmutable(cell_id.0)),
            LockOwner::Partition(pid) if pid != tx.partition_id => {
                return Err(StaticLockError::ForeignPartitionCell(cell_id.0));
            }
            LockOwner::Partition(_) => {}
        }
        if target.site_type != site_type {
            return Err(StaticLockError::SiteTypeMismatch);
        }
        if !part.region.contains_point(new_x, new_y) {
            return Err(StaticLockError::MoveOutOfPartitionBounds);
        }
        if self
            .cells
            .iter()
            .enumerate()
            .any(|(i, c)| i != idx && c.x == new_x && c.y == new_y)
        {
            return Err(StaticLockError::SiteOccupied);
        }

        self.cells[idx].x = new_x;
        self.cells[idx].y = new_y;
        tx.accepted_writes = tx.accepted_writes.saturating_add(1);
        Ok(())
    }

    /// Updates a routed PIP owned by `tx.partition_id`.
    pub fn apply_pip_edit(
        &mut self,
        tx: &mut ReconfigTx,
        pip_id: PipId,
        new_net_id: u32,
    ) -> Result<(), StaticLockError> {
        if tx.base_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        if !tx.decoupler_asserted {
            return Err(StaticLockError::PartitionNotIsolated);
        }
        let Some(idx) = self.pips.iter().position(|p| p.id == pip_id) else {
            return Err(StaticLockError::UnknownPip(pip_id.0));
        };
        match self.pips[idx].owner {
            LockOwner::Static => return Err(StaticLockError::StaticPipImmutable(pip_id.0)),
            LockOwner::Partition(pid) if pid != tx.partition_id => {
                return Err(StaticLockError::ForeignPartitionPip(pip_id.0));
            }
            LockOwner::Partition(_) => {}
        }
        self.pips[idx].net_id = new_net_id;
        tx.accepted_writes = tx.accepted_writes.saturating_add(1);
        Ok(())
    }

    /// Writes one configuration frame word owned exclusively by `tx.partition_id`.
    pub fn apply_frame_write(
        &mut self,
        tx: &mut ReconfigTx,
        addr: FrameAddr,
        value: u32,
    ) -> Result<(), StaticLockError> {
        if tx.base_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        if !tx.decoupler_asserted {
            return Err(StaticLockError::PartitionNotIsolated);
        }
        if addr.0 >= self.floorplan.total_frames {
            return Err(StaticLockError::FrameOutOfRange(addr.0));
        }
        match classify_frame_owner(&self.floorplan, addr.0) {
            FrameOwner::Static => return Err(StaticLockError::StaticFrameImmutable(addr.0)),
            FrameOwner::Partition(pid) if pid == tx.partition_id => {}
            FrameOwner::Partition(_) | FrameOwner::Unassigned => {
                return Err(StaticLockError::FrameOwnerViolation(addr.0));
            }
        }
        self.frames[addr.0 as usize] = value;
        tx.accepted_writes = tx.accepted_writes.saturating_add(1);
        Ok(())
    }

    /// Commits a reconfiguration transaction after re-verifying the static
    /// frame checksum matches the pre-transaction baseline.
    pub fn commit_reconfig(
        &mut self,
        mut tx: ReconfigTx,
    ) -> Result<ReconfigReceipt, StaticLockError> {
        if tx.base_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        let now_checksum = self.static_frame_checksum();
        if now_checksum != tx.static_baseline_checksum {
            return Err(StaticLockError::StaticChecksumDrift);
        }
        tx.decoupler_asserted = false;
        self.epoch = self.epoch.saturating_add(1);
        Ok(ReconfigReceipt {
            partition_id: tx.partition_id,
            new_epoch: self.epoch,
            committed_writes: tx.accepted_writes,
            committed: true,
            verified_static_checksum: now_checksum,
        })
    }

    /// Rolls back all RP mutations from `tx` and verifies the static shell
    /// checksum is unchanged.
    pub fn rollback_reconfig(
        &mut self,
        mut tx: ReconfigTx,
    ) -> Result<ReconfigReceipt, StaticLockError> {
        if tx.base_epoch != self.epoch {
            return Err(StaticLockError::EpochMismatch);
        }
        for orig in &tx.prior_cells {
            if let Some(cell) = self.cells.iter_mut().find(|c| c.id == orig.id) {
                *cell = *orig;
            }
        }
        for orig in &tx.prior_pips {
            if let Some(pip) = self.pips.iter_mut().find(|p| p.id == orig.id) {
                *pip = *orig;
            }
        }
        for &(addr, val) in &tx.prior_frames {
            if let Some(slot) = self.frames.get_mut(addr as usize) {
                *slot = val;
            }
        }
        tx.decoupler_asserted = false;
        let now_checksum = self.static_frame_checksum();
        if now_checksum != tx.static_baseline_checksum {
            return Err(StaticLockError::StaticChecksumDrift);
        }
        self.epoch = self.epoch.saturating_add(1);
        Ok(ReconfigReceipt {
            partition_id: tx.partition_id,
            new_epoch: self.epoch,
            committed_writes: 0,
            committed: false,
            verified_static_checksum: now_checksum,
        })
    }
}
