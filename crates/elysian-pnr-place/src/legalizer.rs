//! Fail-closed CPU placement legality verifier and deterministic discrete
//! legalizer (`DAB-1441`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::model::{
    CellSpec, GridSite, Netlist, PlacedCell, PlacementError, PlacementGrid, Q16_ONE, SlotFootprint,
    TileRect, coord_in_bounds, fixed_pin_preserved, region_within_capacity, site_kind_matches,
    slots_conflict, validate_grid, validate_netlist,
};

/// Summary emitted after [`verify_placement`] accepts a discrete placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegalitySummary {
    /// Total verified cells placed.
    pub cell_count: usize,
    /// Number of fixed cells verified immutable.
    pub fixed_count: usize,
    /// Exact overflow-safe half-perimeter wirelength (HPWL).
    pub hpwl: u64,
    /// Maximum tile occupancy observed in any clock region.
    pub max_region_used: u32,
}

fn build_site_map(grid: &PlacementGrid) -> BTreeMap<(u32, u32), &GridSite> {
    let mut map = BTreeMap::new();
    for site in &grid.sites {
        map.insert((site.x, site.y), site);
    }
    map
}

fn build_region_cap_map(grid: &PlacementGrid) -> BTreeMap<u16, u32> {
    let mut map = BTreeMap::new();
    for region in &grid.regions {
        map.insert(region.id, region.capacity);
    }
    map
}

/// Computes exact weighted half-perimeter wirelength (HPWL) for a placement.
pub fn compute_hpwl(netlist: &Netlist, placements: &[PlacedCell]) -> Result<u64, PlacementError> {
    let mut pos: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    for p in placements {
        if pos.insert(p.cell_id, (p.x, p.y)).is_some() {
            return Err(PlacementError::DuplicatePlacement);
        }
    }

    let mut total: u64 = 0;
    for net in &netlist.nets {
        if net.pins.len() < 2 {
            continue;
        }
        let mut min_x = u32::MAX;
        let mut max_x = 0u32;
        let mut min_y = u32::MAX;
        let mut max_y = 0u32;
        for &pin in &net.pins {
            let &(px, py) = pos.get(&pin).ok_or(PlacementError::MissingCell)?;
            min_x = min_x.min(px);
            max_x = max_x.max(px);
            min_y = min_y.min(py);
            max_y = max_y.max(py);
        }
        let dx = u64::from(max_x.saturating_sub(min_x));
        let dy = u64::from(max_y.saturating_sub(min_y));
        let w = u64::from(net.weight.max(1));
        let net_hpwl = dx
            .checked_add(dy)
            .and_then(|d| d.checked_mul(w))
            .ok_or(PlacementError::ArithmeticOverflow)?;
        total = total
            .checked_add(net_hpwl)
            .ok_or(PlacementError::ArithmeticOverflow)?;
    }
    Ok(total)
}

/// Fail-closed CPU legality checker verifying every invariant required before
/// accepting any GPU-proposed or CPU-proposed placement:
///
/// 1. Exact cell bijection (no missing, duplicate, or unknown cell IDs).
/// 2. Overflow-safe grid bounds for every cell footprint.
/// 3. Exact fixed-pin immutability `(fixed_x, fixed_y, fixed_slot)`.
/// 4. Site existence, resource-type match, and slot capacity at every tile.
/// 5. Zero footprint overlap / duplicate slot conflicts across all pairs.
/// 6. Clock-region tile capacity compliance.
pub fn verify_placement(
    grid: &PlacementGrid,
    netlist: &Netlist,
    placements: &[PlacedCell],
) -> Result<LegalitySummary, PlacementError> {
    validate_grid(grid)?;
    validate_netlist(grid, netlist)?;

    if placements.len() != netlist.cells.len() {
        return Err(PlacementError::LengthMismatch);
    }

    let cells_by_id: BTreeMap<u32, &CellSpec> = netlist.cells.iter().map(|c| (c.id, c)).collect();
    let sites = build_site_map(grid);
    let region_caps = build_region_cap_map(grid);
    let mut region_used: BTreeMap<u16, u32> = BTreeMap::new();
    let mut accepted: Vec<(&CellSpec, PlacedCell)> = Vec::with_capacity(placements.len());
    let mut seen = BTreeMap::new();
    let mut fixed_count = 0usize;

    for &p in placements {
        let &cell = cells_by_id
            .get(&p.cell_id)
            .ok_or(PlacementError::UnknownPlacedCell)?;
        if seen.insert(p.cell_id, ()).is_some() {
            return Err(PlacementError::DuplicatePlacement);
        }
        if !coord_in_bounds(p.x, p.y, cell.width, cell.height, grid.width, grid.height) {
            return Err(PlacementError::OutOfBounds);
        }
        if !fixed_pin_preserved(
            cell.fixed,
            cell.fixed_x,
            cell.fixed_y,
            cell.fixed_slot,
            p.x,
            p.y,
            p.slot,
        ) {
            return Err(PlacementError::FixedPinMoved);
        }
        if cell.fixed {
            fixed_count += 1;
        }

        for dy in 0..cell.height {
            for dx in 0..cell.width {
                let tx =
                    p.x.checked_add(dx)
                        .ok_or(PlacementError::ArithmeticOverflow)?;
                let ty =
                    p.y.checked_add(dy)
                        .ok_or(PlacementError::ArithmeticOverflow)?;
                let site = sites.get(&(tx, ty)).ok_or(PlacementError::SiteNotFound)?;
                if !site_kind_matches(cell.kind, site.kind) {
                    return Err(PlacementError::SiteTypeMismatch);
                }
                if p.slot >= site.capacity {
                    return Err(PlacementError::OverlapOrCapacityExceeded);
                }
                let cap = *region_caps
                    .get(&site.region_id)
                    .ok_or(PlacementError::ClockRegionMismatch)?;
                let used = region_used.get(&site.region_id).copied().unwrap_or(0);
                if !region_within_capacity(used, 1, cap) {
                    return Err(PlacementError::ClockRegionCapacityExceeded);
                }
                region_used.insert(site.region_id, used + 1);
            }
        }

        for &(other_cell, other_p) in &accepted {
            let cur_fp = SlotFootprint {
                rect: TileRect {
                    x: p.x,
                    y: p.y,
                    width: cell.width,
                    height: cell.height,
                },
                slot: p.slot,
            };
            let other_fp = SlotFootprint {
                rect: TileRect {
                    x: other_p.x,
                    y: other_p.y,
                    width: other_cell.width,
                    height: other_cell.height,
                },
                slot: other_p.slot,
            };
            if slots_conflict(cur_fp, other_fp) {
                return Err(PlacementError::OverlapOrCapacityExceeded);
            }
        }

        accepted.push((cell, p));
    }

    if seen.len() != netlist.cells.len() {
        return Err(PlacementError::MissingCell);
    }

    let max_region_used = region_used.values().copied().max().unwrap_or(0);
    let hpwl = compute_hpwl(netlist, placements)?;

    Ok(LegalitySummary {
        cell_count: placements.len(),
        fixed_count,
        hpwl,
        max_region_used,
    })
}

struct LegalizerCtx<'a> {
    grid: &'a PlacementGrid,
    sites: &'a BTreeMap<(u32, u32), &'a GridSite>,
    region_caps: &'a BTreeMap<u16, u32>,
    region_used: &'a BTreeMap<u16, u32>,
    placed: &'a [(&'a CellSpec, PlacedCell)],
}

fn can_place_candidate(ctx: &LegalizerCtx<'_>, cell: &CellSpec, x: u32, y: u32, slot: u16) -> bool {
    if !coord_in_bounds(
        x,
        y,
        cell.width,
        cell.height,
        ctx.grid.width,
        ctx.grid.height,
    ) {
        return false;
    }
    let mut delta_region: BTreeMap<u16, u32> = BTreeMap::new();
    for dy in 0..cell.height {
        for dx in 0..cell.width {
            let Some(tx) = x.checked_add(dx) else {
                return false;
            };
            let Some(ty) = y.checked_add(dy) else {
                return false;
            };
            let Some(site) = ctx.sites.get(&(tx, ty)) else {
                return false;
            };
            if !site_kind_matches(cell.kind, site.kind) || slot >= site.capacity {
                return false;
            }
            let Some(&cap) = ctx.region_caps.get(&site.region_id) else {
                return false;
            };
            let cur_used = ctx.region_used.get(&site.region_id).copied().unwrap_or(0);
            let cur_add = delta_region.get(&site.region_id).copied().unwrap_or(0);
            let Some(next_add) = cur_add.checked_add(1) else {
                return false;
            };
            if !region_within_capacity(cur_used, next_add, cap) {
                return false;
            }
            delta_region.insert(site.region_id, next_add);
        }
    }

    let cand_fp = SlotFootprint {
        rect: TileRect {
            x,
            y,
            width: cell.width,
            height: cell.height,
        },
        slot,
    };
    for &(other_cell, other_p) in ctx.placed {
        let other_fp = SlotFootprint {
            rect: TileRect {
                x: other_p.x,
                y: other_p.y,
                width: other_cell.width,
                height: other_cell.height,
            },
            slot: other_p.slot,
        };
        if slots_conflict(cand_fp, other_fp) {
            return false;
        }
    }

    true
}

fn commit_region_usage(
    sites: &BTreeMap<(u32, u32), &GridSite>,
    region_used: &mut BTreeMap<u16, u32>,
    cell: &CellSpec,
    x: u32,
    y: u32,
) -> Result<(), PlacementError> {
    for dy in 0..cell.height {
        for dx in 0..cell.width {
            let tx = x
                .checked_add(dx)
                .ok_or(PlacementError::ArithmeticOverflow)?;
            let ty = y
                .checked_add(dy)
                .ok_or(PlacementError::ArithmeticOverflow)?;
            let site = sites.get(&(tx, ty)).ok_or(PlacementError::SiteNotFound)?;
            let used = region_used.get(&site.region_id).copied().unwrap_or(0);
            let next = used
                .checked_add(1)
                .ok_or(PlacementError::ArithmeticOverflow)?;
            region_used.insert(site.region_id, next);
        }
    }
    Ok(())
}

/// Deterministically legalizes continuous Q16.16 `(x, y)` targets onto valid
/// discrete grid sites, always passing [`verify_placement`] before returning.
pub fn legalize_to_grid(
    grid: &PlacementGrid,
    netlist: &Netlist,
    targets_q16: &[(i32, i32)],
) -> Result<Vec<PlacedCell>, PlacementError> {
    validate_grid(grid)?;
    validate_netlist(grid, netlist)?;

    if targets_q16.len() != netlist.cells.len() {
        return Err(PlacementError::LengthMismatch);
    }

    let sites = build_site_map(grid);
    let region_caps = build_region_cap_map(grid);
    let mut region_used: BTreeMap<u16, u32> = BTreeMap::new();
    let mut placed_records: Vec<(&CellSpec, PlacedCell)> = Vec::with_capacity(netlist.cells.len());
    let mut out_by_idx: Vec<Option<PlacedCell>> = vec![None; netlist.cells.len()];

    // 1. Place and validate all fixed cells first.
    for (idx, cell) in netlist.cells.iter().enumerate() {
        if !cell.fixed {
            continue;
        }
        let ctx = LegalizerCtx {
            grid,
            sites: &sites,
            region_caps: &region_caps,
            region_used: &region_used,
            placed: &placed_records,
        };
        if !can_place_candidate(&ctx, cell, cell.fixed_x, cell.fixed_y, cell.fixed_slot) {
            return Err(PlacementError::Unlegalizable);
        }
        commit_region_usage(&sites, &mut region_used, cell, cell.fixed_x, cell.fixed_y)?;
        let p = PlacedCell {
            cell_id: cell.id,
            x: cell.fixed_x,
            y: cell.fixed_y,
            slot: cell.fixed_slot,
        };
        placed_records.push((cell, p));
        out_by_idx[idx] = Some(p);
    }

    // 2. Order movable cells deterministically: larger footprint first, then
    //    higher weight, then smaller cell_id.
    let mut movable: Vec<usize> = netlist
        .cells
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.fixed)
        .map(|(idx, _)| idx)
        .collect();
    movable.sort_by(|&a, &b| {
        let ca = &netlist.cells[a];
        let cb = &netlist.cells[b];
        let area_a = u64::from(ca.width) * u64::from(ca.height);
        let area_b = u64::from(cb.width) * u64::from(cb.height);
        area_b
            .cmp(&area_a)
            .then_with(|| cb.weight.cmp(&ca.weight))
            .then_with(|| ca.id.cmp(&cb.id))
    });

    // 3. Snap each movable cell to the nearest legal compatible site.
    for idx in movable {
        let cell = &netlist.cells[idx];
        let (tx_q16, ty_q16) = targets_q16[idx];
        let mut best: Option<(i64, u32, u32, u16)> = None;

        for site in &grid.sites {
            if !site_kind_matches(cell.kind, site.kind) {
                continue;
            }
            let max_slot = if cell.width == 1 && cell.height == 1 {
                site.capacity
            } else {
                1.min(site.capacity)
            };
            let sx_q16 = i64::from(site.x) * i64::from(Q16_ONE);
            let sy_q16 = i64::from(site.y) * i64::from(Q16_ONE);
            let dist = (sx_q16 - i64::from(tx_q16))
                .abs()
                .saturating_add((sy_q16 - i64::from(ty_q16)).abs());

            for slot in 0..max_slot {
                let candidate_key = (dist, site.y, site.x, slot);
                if let Some(best_key) = best
                    && candidate_key >= best_key
                {
                    continue;
                }
                let ctx = LegalizerCtx {
                    grid,
                    sites: &sites,
                    region_caps: &region_caps,
                    region_used: &region_used,
                    placed: &placed_records,
                };
                if can_place_candidate(&ctx, cell, site.x, site.y, slot) {
                    best = Some(candidate_key);
                }
            }
        }

        let (_, by, bx, bslot) = best.ok_or(PlacementError::Unlegalizable)?;
        commit_region_usage(&sites, &mut region_used, cell, bx, by)?;
        let p = PlacedCell {
            cell_id: cell.id,
            x: bx,
            y: by,
            slot: bslot,
        };
        placed_records.push((cell, p));
        out_by_idx[idx] = Some(p);
    }

    let placements: Vec<PlacedCell> = out_by_idx
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(PlacementError::MissingCell)?;

    // Fail-closed post-condition: never return an unverified placement.
    verify_placement(grid, netlist, &placements)?;
    Ok(placements)
}
