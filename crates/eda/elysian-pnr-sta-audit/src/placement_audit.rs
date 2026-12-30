//! Adversarial GPU analytical placement legality auditor (`85C`, `DAB-1441`).

use crate::PnrAuditError;

/// Die-level placement constraints passed to the fail-closed CPU checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacementSpec {
    /// Die width in grid units.
    pub die_width: u32,
    /// Die height in grid units.
    pub die_height: u32,
    /// Maximum cells permitted per clock region.
    pub max_clock_region_cells: u32,
}

/// Candidate cell placement emitted by an untrusted GPU kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacementCell {
    /// Proposed X origin.
    pub x: u32,
    /// Proposed Y origin.
    pub y: u32,
    /// Cell width (`> 0`).
    pub width: u32,
    /// Cell height (`> 0`).
    pub height: u32,
    /// Required site-type tag.
    pub required_site_type: u16,
    /// Actual target site-type tag.
    pub actual_site_type: u16,
    /// Whether this cell is a fixed/locked IO or macro pin.
    pub is_fixed: bool,
    /// Original fixed X coordinate (checked when `is_fixed`).
    pub fixed_x: u32,
    /// Original fixed Y coordinate (checked when `is_fixed`).
    pub fixed_y: u32,
    /// Assigned cell count inside the target clock region (including this cell).
    pub clock_region_used: u32,
}

/// Pure scalar placement legality kernel mirrored in Verus and Kani.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn is_placement_cell_valid(
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    die_width: u32,
    die_height: u32,
    required_site: u16,
    actual_site: u16,
    is_fixed: bool,
    fixed_x: u32,
    fixed_y: u32,
    clock_region_used: u32,
    max_clock_region_cells: u32,
) -> bool {
    if width == 0 || height == 0 || required_site != actual_site {
        return false;
    }
    if is_fixed && (x != fixed_x || y != fixed_y) {
        return false;
    }
    if clock_region_used > max_clock_region_cells {
        return false;
    }
    let Some(x_end) = x.checked_add(width) else {
        return false;
    };
    let Some(y_end) = y.checked_add(height) else {
        return false;
    };
    x_end <= die_width && y_end <= die_height
}

/// Overflow-free 2D half-open rectangle overlap predicate.
#[must_use]
pub const fn rects_overlap(a: &PlacementCell, b: &PlacementCell) -> bool {
    let Some(a_x2) = a.x.checked_add(a.width) else {
        return true;
    };
    let Some(a_y2) = a.y.checked_add(a.height) else {
        return true;
    };
    let Some(b_x2) = b.x.checked_add(b.width) else {
        return true;
    };
    let Some(b_y2) = b.y.checked_add(b.height) else {
        return true;
    };
    a.x < b_x2 && b.x < a_x2 && a.y < b_y2 && b.y < a_y2
}

/// Validates a GPU-reported scalar objective score (rejects NaN, Inf, and negative values).
pub const fn validate_placement_score(score: f64) -> Result<f64, PnrAuditError> {
    if score.is_finite() && score >= 0.0 {
        Ok(score)
    } else {
        Err(PnrAuditError::PoisonedScore)
    }
}

/// Validates a candidate [`PlacementCell`] against die-level [`PlacementSpec`].
pub const fn validate_placement_cell(
    spec: &PlacementSpec,
    cell: &PlacementCell,
) -> Result<(), PnrAuditError> {
    if is_placement_cell_valid(
        cell.x,
        cell.y,
        cell.width,
        cell.height,
        spec.die_width,
        spec.die_height,
        cell.required_site_type,
        cell.actual_site_type,
        cell.is_fixed,
        cell.fixed_x,
        cell.fixed_y,
        cell.clock_region_used,
        spec.max_clock_region_cells,
    ) {
        Ok(())
    } else {
        Err(PnrAuditError::IllegalPlacement)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn spec() -> PlacementSpec {
        PlacementSpec {
            die_width: 100,
            die_height: 100,
            max_clock_region_cells: 16,
        }
    }

    fn base_cell() -> PlacementCell {
        PlacementCell {
            x: 10,
            y: 20,
            width: 4,
            height: 2,
            required_site_type: 1,
            actual_site_type: 1,
            is_fixed: false,
            fixed_x: 0,
            fixed_y: 0,
            clock_region_used: 8,
        }
    }

    #[test]
    fn allows_legal_cell_and_rejects_poisoned_gpu_outputs() {
        let s = spec();
        let c = base_cell();
        assert_eq!(validate_placement_cell(&s, &c), Ok(()));
        assert_eq!(validate_placement_score(42.5), Ok(42.5));
        assert_eq!(
            validate_placement_score(f64::NAN),
            Err(PnrAuditError::PoisonedScore)
        );
        assert_eq!(
            validate_placement_score(f64::INFINITY),
            Err(PnrAuditError::PoisonedScore)
        );
        assert_eq!(
            validate_placement_score(-0.1),
            Err(PnrAuditError::PoisonedScore)
        );

        for bad in [
            PlacementCell { x: 98, ..c },
            PlacementCell {
                x: u32::MAX - 1,
                ..c
            },
            PlacementCell {
                actual_site_type: 2,
                ..c
            },
            PlacementCell {
                is_fixed: true,
                fixed_x: 1,
                fixed_y: 20,
                ..c
            },
            PlacementCell {
                clock_region_used: 17,
                ..c
            },
            PlacementCell { width: 0, ..c },
        ] {
            assert_eq!(
                validate_placement_cell(&s, &bad),
                Err(PnrAuditError::IllegalPlacement)
            );
        }

        let neighbor = PlacementCell { x: 12, ..c };
        let disjoint = PlacementCell { x: 14, ..c };
        assert!(rects_overlap(&c, &neighbor));
        assert!(!rects_overlap(&c, &disjoint));
    }
}
