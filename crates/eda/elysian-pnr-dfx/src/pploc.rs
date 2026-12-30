//! Partition-pin (PPLOC) boundary routing and isolation-decoupler checks.

use alloc::vec::Vec;

use crate::floorplan::{DeviceFloorplan, validate_floorplan};

/// Maximum number of PPLOC boundary pins allowed across one device floorplan.
pub const MAX_PPLOC_PINS: usize = 512;

/// Cardinal edge of a reconfigurable partition boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BoundaryEdge {
    /// Top horizontal boundary (`y == region.y1`).
    North,
    /// Bottom horizontal boundary (`y == region.y0`).
    South,
    /// Right vertical boundary (`x == region.x1`).
    East,
    /// Left vertical boundary (`x == region.x0`).
    West,
}

/// Signal direction across a PR/DFX partition boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PplocDirection {
    /// Driven by immutable static logic into the RP.
    StaticToRp,
    /// Driven by the RP into immutable static logic (requires a decoupler).
    RpToStatic,
    /// Undifferentiated bidirectional pin (rejected fail-closed).
    Bidirectional,
}

/// One partition-pin (PPLOC) anchor placed on an RP perimeter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PplocPin {
    /// Unique non-zero pin identifier.
    pub id: u32,
    /// Owning reconfigurable partition identifier.
    pub partition_id: u32,
    /// Signal direction across the boundary.
    pub direction: PplocDirection,
    /// Fabric X tile coordinate.
    pub x: u32,
    /// Fabric Y tile coordinate.
    pub y: u32,
    /// Logical net identifier crossing the boundary.
    pub net_id: u32,
    /// Whether an active isolation decoupler/clamp gates this pin.
    pub has_decoupler: bool,
    /// Declared boundary edge of the owning RP.
    pub boundary_edge: BoundaryEdge,
}

/// Validated deterministic boundary route assignment for a PPLOC pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PplocRoute {
    /// Pin identifier.
    pub pin_id: u32,
    /// Owning partition identifier.
    pub partition_id: u32,
    /// Boundary edge assigned to this pin.
    pub boundary_edge: BoundaryEdge,
    /// Fabric X tile coordinate.
    pub x: u32,
    /// Fabric Y tile coordinate.
    pub y: u32,
    /// Logical net identifier.
    pub net_id: u32,
    /// `true` when the pin requires active clamping during reconfiguration.
    pub decoupler_required: bool,
}

/// Errors produced when validating or routing PPLOC boundary pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PplocError {
    /// Underlying device floorplan is invalid.
    InvalidFloorplan,
    /// Input exceeds `MAX_PPLOC_PINS`.
    TooManyPins,
    /// Pin ID is zero or duplicated.
    InvalidPinId(u32),
    /// Pin references an unknown partition ID.
    UnknownPartition(u32),
    /// Bidirectional pins are disallowed; split into directional pins.
    BidirectionalDisallowed(u32),
    /// Pin coordinates do not lie on the owning RP perimeter.
    NotOnPerimeter(u32),
    /// Declared `boundary_edge` does not match the pin's coordinate.
    EdgeMismatch(u32),
    /// An `RpToStatic` output pin lacks a hardware decoupler/isolation clamp.
    MissingDecoupler(u32),
    /// Two pins collide at the same `(x, y)` coordinate.
    DuplicateCoordinate(u32, u32),
}

/// Returns `true` when `(x, y)` lies on the declared `edge` of an inclusive rect.
#[must_use]
pub const fn matches_boundary_edge(
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    x: u32,
    y: u32,
    edge: BoundaryEdge,
) -> bool {
    if x0 > x1 || y0 > y1 || x < x0 || x > x1 || y < y0 || y > y1 {
        return false;
    }
    match edge {
        BoundaryEdge::North => y == y1,
        BoundaryEdge::South => y == y0,
        BoundaryEdge::East => x == x1,
        BoundaryEdge::West => x == x0,
    }
}

/// Validates all PPLOC pins against `fp` and returns deterministic sorted routes.
pub fn validate_pploc_pins(
    fp: &DeviceFloorplan,
    pins: &[PplocPin],
) -> Result<Vec<PplocRoute>, PplocError> {
    validate_floorplan(fp).map_err(|_| PplocError::InvalidFloorplan)?;
    if pins.len() > MAX_PPLOC_PINS {
        return Err(PplocError::TooManyPins);
    }

    let mut routes = Vec::with_capacity(pins.len());
    for (i, pin) in pins.iter().enumerate() {
        if pin.id == 0 {
            return Err(PplocError::InvalidPinId(0));
        }
        if matches!(pin.direction, PplocDirection::Bidirectional) {
            return Err(PplocError::BidirectionalDisallowed(pin.id));
        }
        let Some(part) = fp.partitions.iter().find(|p| p.id == pin.partition_id) else {
            return Err(PplocError::UnknownPartition(pin.partition_id));
        };
        if !part.region.is_on_perimeter(pin.x, pin.y) {
            return Err(PplocError::NotOnPerimeter(pin.id));
        }
        if !matches_boundary_edge(
            part.region.x0,
            part.region.y0,
            part.region.x1,
            part.region.y1,
            pin.x,
            pin.y,
            pin.boundary_edge,
        ) {
            return Err(PplocError::EdgeMismatch(pin.id));
        }
        if matches!(pin.direction, PplocDirection::RpToStatic) && !pin.has_decoupler {
            return Err(PplocError::MissingDecoupler(pin.id));
        }
        for prev in &pins[..i] {
            if prev.id == pin.id {
                return Err(PplocError::InvalidPinId(pin.id));
            }
            if prev.x == pin.x && prev.y == pin.y {
                return Err(PplocError::DuplicateCoordinate(pin.x, pin.y));
            }
        }

        routes.push(PplocRoute {
            pin_id: pin.id,
            partition_id: pin.partition_id,
            boundary_edge: pin.boundary_edge,
            x: pin.x,
            y: pin.y,
            net_id: pin.net_id,
            decoupler_required: matches!(pin.direction, PplocDirection::RpToStatic),
        });
    }

    routes.sort_by_key(|r| (r.partition_id, r.boundary_edge, r.y, r.x, r.pin_id));
    Ok(routes)
}
