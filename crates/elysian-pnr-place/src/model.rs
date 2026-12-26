//! Core placement model, overflow-safe geometry predicates, and bit-level
//! IEEE-754 coordinate sanitization for untrusted GPU proposals (`DAB-1441`).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Maximum supported placement grid dimension in tiles (width or height).
pub const MAX_GRID_DIM: u32 = 4_096;
/// Maximum supported cell count in a single placement problem.
pub const MAX_CELLS: usize = 4_096;
/// Maximum supported net count in a single placement problem.
pub const MAX_NETS: usize = 8_192;
/// Maximum supported pin count on any single net.
pub const MAX_PINS_PER_NET: usize = 64;
/// Maximum supported clock regions on a device grid.
pub const MAX_REGIONS: usize = 64;
/// Maximum supported packing slots on a single site tile.
pub const MAX_SLOTS_PER_SITE: u16 = 64;
/// Maximum supported rectangular footprint width or height for a single cell.
pub const MAX_CELL_FOOTPRINT: u32 = 64;
/// Fixed-point Q16.16 representation of `1.0`.
pub const Q16_ONE: i32 = 1 << 16;

/// FPGA site resource category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SiteKind {
    /// Configurable logic block (LUT/FF packing slots).
    Clb,
    /// Block RAM tile.
    Bram,
    /// DSP / MAC slice tile.
    Dsp,
    /// I/O pad bank tile.
    Io,
    /// Global or regional clock buffer tile.
    ClockBuf,
}

/// Clock region bounding box and total cell-slot capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockRegionSpec {
    /// Unique clock region identifier.
    pub id: u16,
    /// Origin X coordinate in tiles.
    pub x0: u32,
    /// Origin Y coordinate in tiles.
    pub y0: u32,
    /// Region width in tiles (`> 0`).
    pub width: u32,
    /// Region height in tiles (`> 0`).
    pub height: u32,
    /// Maximum placed cell tiles permitted inside this clock region.
    pub capacity: u32,
}

/// Single discrete placement site on the FPGA fabric grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridSite {
    /// Site X coordinate in tiles.
    pub x: u32,
    /// Site Y coordinate in tiles.
    pub y: u32,
    /// Site resource type.
    pub kind: SiteKind,
    /// Number of packing slots available at this site (`1..=MAX_SLOTS_PER_SITE`).
    pub capacity: u16,
    /// Owning clock region ID.
    pub region_id: u16,
}

/// Device placement grid describing sites and clock regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementGrid {
    /// Grid width in tiles (`1..=MAX_GRID_DIM`).
    pub width: u32,
    /// Grid height in tiles (`1..=MAX_GRID_DIM`).
    pub height: u32,
    /// Discrete placeable site tiles.
    pub sites: Vec<GridSite>,
    /// Clock region descriptors governing capacity bounds.
    pub regions: Vec<ClockRegionSpec>,
}

/// Placeable logic, memory, DSP, I/O, or clock cell specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellSpec {
    /// Unique cell identifier.
    pub id: u32,
    /// Required site resource kind.
    pub kind: SiteKind,
    /// Footprint width in tiles (`1..=MAX_CELL_FOOTPRINT`).
    pub width: u32,
    /// Footprint height in tiles (`1..=MAX_CELL_FOOTPRINT`).
    pub height: u32,
    /// Relative placement priority weight.
    pub weight: u32,
    /// When `true`, the cell is locked to `(fixed_x, fixed_y, fixed_slot)`.
    pub fixed: bool,
    /// Locked X coordinate when `fixed == true`.
    pub fixed_x: u32,
    /// Locked Y coordinate when `fixed == true`.
    pub fixed_y: u32,
    /// Locked site slot when `fixed == true`.
    pub fixed_slot: u16,
}

/// Multi-pin hyperedge net connecting cells by ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSpec {
    /// Net identifier.
    pub id: u32,
    /// Net wirelength criticality weight (`>= 1` recommended).
    pub weight: u32,
    /// Cell IDs connected to this net.
    pub pins: Vec<u32>,
}

/// Placement netlist consisting of cells and weighted hyperedge nets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Netlist {
    /// Cells to be placed on the fabric grid.
    pub cells: Vec<CellSpec>,
    /// Nets connecting cells.
    pub nets: Vec<NetSpec>,
}

/// Discrete placement assignment for a single cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedCell {
    /// Placed cell identifier.
    pub cell_id: u32,
    /// Assigned origin X coordinate in tiles.
    pub x: u32,
    /// Assigned origin Y coordinate in tiles.
    pub y: u32,
    /// Assigned packing slot index at the site (`0..site.capacity`).
    pub slot: u16,
}

/// Final accepted placement result returned by the placer pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementResult {
    /// Verified legal discrete cell placements.
    pub placements: Vec<PlacedCell>,
    /// Exact overflow-safe half-perimeter wirelength (HPWL).
    pub hpwl: u64,
    /// Backend path that produced this verified placement.
    pub backend: crate::gpu_contract::BackendUsed,
    /// Number of analytical solver iterations executed.
    pub iterations: u32,
}

/// Tagged failure reason returned across validation, GPU sanitization,
/// legalization, and dispatch gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementError {
    /// Grid has zero width or height.
    GridEmpty,
    /// Grid dimension exceeds `MAX_GRID_DIM`.
    GridTooLarge,
    /// Clock region definition is invalid or duplicated.
    InvalidRegion,
    /// Grid site coordinate, capacity, or region reference is invalid or duplicated.
    InvalidSite,
    /// Netlist cell count exceeds `MAX_CELLS`.
    TooManyCells,
    /// Netlist net count exceeds `MAX_NETS`.
    TooManyNets,
    /// A net has more than `MAX_PINS_PER_NET` pins.
    TooManyPins,
    /// Two cells share the same `CellSpec::id`.
    DuplicateCellId,
    /// A net pin references a cell ID not present in the netlist.
    UnknownCellPin,
    /// A cell has zero footprint width or height.
    ZeroFootprint,
    /// A cell footprint exceeds `MAX_CELL_FOOTPRINT`.
    FootprintTooLarge,
    /// A fixed cell has coordinates outside grid bounds.
    InvalidFixedCoord,
    /// Proposal vector length does not match netlist cell count.
    LengthMismatch,
    /// Two placement entries reference the same cell ID.
    DuplicatePlacement,
    /// At least one netlist cell is missing from the placement slice.
    MissingCell,
    /// A placement entry references an unknown cell ID.
    UnknownPlacedCell,
    /// Placed cell origin or footprint extends outside the grid.
    OutOfBounds,
    /// A tile covered by a placed cell has no site entry in the grid.
    SiteNotFound,
    /// Site resource kind does not match the placed cell kind.
    SiteTypeMismatch,
    /// Two placed cells overlap or exceed a site's slot capacity.
    OverlapOrCapacityExceeded,
    /// A fixed cell was moved from its locked `(fixed_x, fixed_y, fixed_slot)`.
    FixedPinMoved,
    /// A site falls outside its declared clock region bounding box.
    ClockRegionMismatch,
    /// Clock region cell capacity was exceeded.
    ClockRegionCapacityExceeded,
    /// Raw GPU IEEE-754 output contained NaN or infinity.
    NonFiniteGpuOutput,
    /// Raw GPU output was negative or exceeded the grid upper bound.
    GpuOutputOutOfRange,
    /// GPU backend is unavailable (for example, hardware-blocked without RTX/GPU).
    GpuBackendUnavailable,
    /// GPU backend reported a poisoned or faulted execution state.
    GpuBackendPoisoned,
    /// Cooperative-matrix kernel contract failed bounds validation.
    InvalidKernelContract,
    /// Dispatch gate has already been revoked.
    GateRevoked,
    /// No legal site assignment exists for at least one cell.
    Unlegalizable,
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
}

/// Axis-aligned rectangle in fabric grid tile coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileRect {
    /// Origin X coordinate in tiles.
    pub x: u32,
    /// Origin Y coordinate in tiles.
    pub y: u32,
    /// Width in tiles.
    pub width: u32,
    /// Height in tiles.
    pub height: u32,
}

/// Footprint plus packing slot assigned to a placed cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotFootprint {
    /// Tile bounding rectangle.
    pub rect: TileRect,
    /// Packing slot index at the origin site.
    pub slot: u16,
}

/// Overflow-safe bounding check for a rectangle `(x, y, w, h)` inside
/// `(grid_w, grid_h)`.
#[must_use]
pub const fn coord_in_bounds(x: u32, y: u32, w: u32, h: u32, grid_w: u32, grid_h: u32) -> bool {
    if w == 0 || h == 0 {
        return false;
    }
    let Some(end_x) = x.checked_add(w) else {
        return false;
    };
    let Some(end_y) = y.checked_add(h) else {
        return false;
    };
    end_x <= grid_w && end_y <= grid_h
}

/// Overflow-safe intersection test for two axis-aligned tile rectangles.
/// Returns `true` when either rectangle overflows `u32` (fail-closed).
#[must_use]
pub const fn rects_overlap(a: TileRect, b: TileRect) -> bool {
    let (Some(a_x2), Some(a_y2), Some(b_x2), Some(b_y2)) = (
        a.x.checked_add(a.width),
        a.y.checked_add(a.height),
        b.x.checked_add(b.width),
        b.y.checked_add(b.height),
    ) else {
        return true;
    };
    a.x < b_x2 && b.x < a_x2 && a.y < b_y2 && b.y < a_y2
}

/// Returns `true` when two placed cells conflict on overlapping tiles.
/// Multi-slot sharing is allowed only for single-tile (`1x1`) cells assigned
/// to distinct slots on the same site.
#[must_use]
pub const fn slots_conflict(a: SlotFootprint, b: SlotFootprint) -> bool {
    if !rects_overlap(a.rect, b.rect) {
        return false;
    }
    let both_single_tile =
        a.rect.width == 1 && a.rect.height == 1 && b.rect.width == 1 && b.rect.height == 1;
    if both_single_tile && a.rect.x == b.rect.x && a.rect.y == b.rect.y {
        return a.slot == b.slot;
    }
    true
}

/// Returns `true` when `cell_kind` matches `site_kind`.
#[must_use]
pub const fn site_kind_matches(cell_kind: SiteKind, site_kind: SiteKind) -> bool {
    matches!(
        (cell_kind, site_kind),
        (SiteKind::Clb, SiteKind::Clb)
            | (SiteKind::Bram, SiteKind::Bram)
            | (SiteKind::Dsp, SiteKind::Dsp)
            | (SiteKind::Io, SiteKind::Io)
            | (SiteKind::ClockBuf, SiteKind::ClockBuf)
    )
}

/// Returns `true` when a fixed cell remains at its exact locked coordinate and
/// slot, or when the cell is movable.
#[must_use]
pub const fn fixed_pin_preserved(
    fixed: bool,
    fx: u32,
    fy: u32,
    fslot: u16,
    px: u32,
    py: u32,
    pslot: u16,
) -> bool {
    !fixed || (fx == px && fy == py && fslot == pslot)
}

/// Overflow-safe clock-region capacity test (`used + add <= capacity`).
#[must_use]
pub const fn region_within_capacity(used: u32, add: u32, capacity: u32) -> bool {
    match used.checked_add(add) {
        Some(total) => total <= capacity,
        None => false,
    }
}

/// Decodes raw IEEE-754 binary32 bits from an untrusted GPU proposal into a
/// non-negative Q16.16 fixed-point coordinate bounded by `[0, max_bound << 16]`.
///
/// Pure integer bit manipulation avoids platform-dependent floating-point
/// behavior and guarantees NaN, Inf, negative non-zero, and out-of-range
/// values are rejected before legalization.
pub const fn decode_finite_gpu_coord_q16(bits: u32, max_bound: u32) -> Result<i32, PlacementError> {
    if max_bound > MAX_GRID_DIM {
        return Err(PlacementError::GridTooLarge);
    }
    let sign = bits >> 31;
    let exp = (bits >> 23) & 0xFF;
    let frac = bits & 0x007F_FFFF;

    if exp == 0xFF {
        return Err(PlacementError::NonFiniteGpuOutput);
    }
    if exp == 0 {
        // +0.0, -0.0, and positive subnormals (< 2^-126) quantize cleanly to 0;
        // negative non-zero subnormals are out of range.
        if sign == 1 && frac != 0 {
            return Err(PlacementError::GpuOutputOutOfRange);
        }
        return Ok(0);
    }
    if sign == 1 {
        return Err(PlacementError::GpuOutputOutOfRange);
    }

    let max_q16 = (max_bound as i64) << 16;
    let unbiased_exp = (exp as i32) - 127;
    let mant = (1u64 << 23) | (frac as u64);
    let shift = unbiased_exp - 7;

    let q: i64 = if shift < -23 {
        0
    } else if shift < 0 {
        (mant >> (-shift)) as i64
    } else if shift > 8 {
        return Err(PlacementError::GpuOutputOutOfRange);
    } else {
        (mant << shift) as i64
    };

    if q > max_q16 {
        return Err(PlacementError::GpuOutputOutOfRange);
    }
    Ok(q as i32)
}

/// Validates a [`PlacementGrid`] against size caps, duplicate IDs/coords, and
/// clock-region containment.
pub fn validate_grid(grid: &PlacementGrid) -> Result<(), PlacementError> {
    if grid.width == 0 || grid.height == 0 {
        return Err(PlacementError::GridEmpty);
    }
    if grid.width > MAX_GRID_DIM || grid.height > MAX_GRID_DIM {
        return Err(PlacementError::GridTooLarge);
    }
    if grid.regions.is_empty() || grid.regions.len() > MAX_REGIONS {
        return Err(PlacementError::InvalidRegion);
    }

    let mut region_ids = BTreeSet::new();
    for region in &grid.regions {
        if !coord_in_bounds(
            region.x0,
            region.y0,
            region.width,
            region.height,
            grid.width,
            grid.height,
        ) {
            return Err(PlacementError::InvalidRegion);
        }
        if !region_ids.insert(region.id) {
            return Err(PlacementError::InvalidRegion);
        }
    }

    let mut coords = BTreeSet::new();
    for site in &grid.sites {
        if !coord_in_bounds(site.x, site.y, 1, 1, grid.width, grid.height) {
            return Err(PlacementError::InvalidSite);
        }
        if site.capacity == 0 || site.capacity > MAX_SLOTS_PER_SITE {
            return Err(PlacementError::InvalidSite);
        }
        if !coords.insert((site.x, site.y)) {
            return Err(PlacementError::InvalidSite);
        }
        let Some(region) = grid.regions.iter().find(|r| r.id == site.region_id) else {
            return Err(PlacementError::ClockRegionMismatch);
        };
        let in_rx = site.x >= region.x0
            && region
                .x0
                .checked_add(region.width)
                .is_some_and(|end| site.x < end);
        let in_ry = site.y >= region.y0
            && region
                .y0
                .checked_add(region.height)
                .is_some_and(|end| site.y < end);
        if !in_rx || !in_ry {
            return Err(PlacementError::ClockRegionMismatch);
        }
    }

    Ok(())
}

/// Validates a [`Netlist`] against cell/net/pin caps, unique IDs, valid pin
/// references, footprint limits, and fixed-cell bounds.
pub fn validate_netlist(grid: &PlacementGrid, netlist: &Netlist) -> Result<(), PlacementError> {
    if netlist.cells.len() > MAX_CELLS {
        return Err(PlacementError::TooManyCells);
    }
    if netlist.nets.len() > MAX_NETS {
        return Err(PlacementError::TooManyNets);
    }

    let mut cell_ids = BTreeSet::new();
    for cell in &netlist.cells {
        if cell.width == 0 || cell.height == 0 {
            return Err(PlacementError::ZeroFootprint);
        }
        if cell.width > MAX_CELL_FOOTPRINT || cell.height > MAX_CELL_FOOTPRINT {
            return Err(PlacementError::FootprintTooLarge);
        }
        if !cell_ids.insert(cell.id) {
            return Err(PlacementError::DuplicateCellId);
        }
        if cell.fixed
            && !coord_in_bounds(
                cell.fixed_x,
                cell.fixed_y,
                cell.width,
                cell.height,
                grid.width,
                grid.height,
            )
        {
            return Err(PlacementError::InvalidFixedCoord);
        }
    }

    for net in &netlist.nets {
        if net.pins.len() > MAX_PINS_PER_NET {
            return Err(PlacementError::TooManyPins);
        }
        for &pin in &net.pins {
            if !cell_ids.contains(&pin) {
                return Err(PlacementError::UnknownCellPin);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_f32_decoder_handles_valid_and_poison_values() {
        assert_eq!(decode_finite_gpu_coord_q16(0.0f32.to_bits(), 64), Ok(0));
        assert_eq!(decode_finite_gpu_coord_q16((-0.0f32).to_bits(), 64), Ok(0));
        assert_eq!(
            decode_finite_gpu_coord_q16(1.0f32.to_bits(), 64),
            Ok(Q16_ONE)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(2.5f32.to_bits(), 64),
            Ok((2 * Q16_ONE) + (Q16_ONE / 2))
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(4096.0f32.to_bits(), MAX_GRID_DIM),
            Ok((MAX_GRID_DIM as i32) << 16)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(f32::NAN.to_bits(), 64),
            Err(PlacementError::NonFiniteGpuOutput)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(f32::INFINITY.to_bits(), 64),
            Err(PlacementError::NonFiniteGpuOutput)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(f32::NEG_INFINITY.to_bits(), 64),
            Err(PlacementError::NonFiniteGpuOutput)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16((-0.25f32).to_bits(), 64),
            Err(PlacementError::GpuOutputOutOfRange)
        );
        assert_eq!(
            decode_finite_gpu_coord_q16(64.5f32.to_bits(), 64),
            Err(PlacementError::GpuOutputOutOfRange)
        );
        // Negative subnormal must fail closed.
        assert_eq!(
            decode_finite_gpu_coord_q16(0x8000_0001, 64),
            Err(PlacementError::GpuOutputOutOfRange)
        );
        // Positive subnormal quantizes to 0.
        assert_eq!(decode_finite_gpu_coord_q16(0x0000_0001, 64), Ok(0));
    }

    #[test]
    fn geometry_predicates_fail_closed_on_overflow() {
        assert!(!coord_in_bounds(u32::MAX, 0, 1, 1, 64, 64));
        assert!(rects_overlap(
            TileRect {
                x: u32::MAX,
                y: 0,
                width: 2,
                height: 1,
            },
            TileRect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
        ));
        assert!(!region_within_capacity(u32::MAX, 1, u32::MAX));
        let unit = TileRect {
            x: 1,
            y: 1,
            width: 1,
            height: 1,
        };
        assert!(slots_conflict(
            SlotFootprint {
                rect: unit,
                slot: 0
            },
            SlotFootprint {
                rect: unit,
                slot: 0
            },
        ));
        assert!(!slots_conflict(
            SlotFootprint {
                rect: unit,
                slot: 0
            },
            SlotFootprint {
                rect: unit,
                slot: 1
            },
        ));
        // Multi-tile footprints cannot share an origin even on different slots.
        assert!(slots_conflict(
            SlotFootprint {
                rect: TileRect {
                    x: 1,
                    y: 1,
                    width: 2,
                    height: 1,
                },
                slot: 0,
            },
            SlotFootprint {
                rect: unit,
                slot: 1
            },
        ));
    }
}
