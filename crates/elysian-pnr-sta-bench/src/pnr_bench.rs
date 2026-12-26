//! Placement legality (`85C`, `DAB-1441`), routing DRC (`85D`, `DAB-1442`),
//! and PR/DFX static-region frame-isolation (`85F`, `DAB-1444`) benchmarks.

use core::hint::black_box;
use std::time::Instant;

use crate::stats::{LatencySummary, summarize_samples_ns};

/// Maximum number of cells supported in the bounded legality check.
pub const MAX_CELLS: usize = 256;

/// Maximum number of static-region frames tracked by the DFX guard.
pub const MAX_STATIC_FRAMES: u32 = 16_384;

/// Axis-aligned integer tile footprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileRect {
    /// Left X coordinate (inclusive).
    pub x: u32,
    /// Bottom Y coordinate (inclusive).
    pub y: u32,
    /// Width in tiles (`>= 1`).
    pub w: u32,
    /// Height in tiles (`>= 1`).
    pub h: u32,
}

/// Returns `true` when two axis-aligned rectangles strictly overlap without
/// integer overflow.
#[must_use]
pub const fn rects_overlap(a: TileRect, b: TileRect) -> bool {
    let Some(ax2) = a.x.checked_add(a.w) else {
        return true;
    };
    let Some(ay2) = a.y.checked_add(a.h) else {
        return true;
    };
    let Some(bx2) = b.x.checked_add(b.w) else {
        return true;
    };
    let Some(by2) = b.y.checked_add(b.h) else {
        return true;
    };
    a.x < bx2 && b.x < ax2 && a.y < by2 && b.y < ay2
}

/// Single placed cell entry checked by [`verify_grid_placement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedCell {
    /// Cell footprint on the die grid.
    pub rect: TileRect,
    /// Whether the cell is pinned to a fixed site.
    pub fixed: bool,
    /// Original fixed coordinate when `fixed == true`.
    pub fixed_xy: (u32, u32),
}

/// Fail-closed CPU placement legality verifier: checks count cap, die bounds,
/// non-zero footprints, fixed-pin locks, and pairwise non-overlap.
#[must_use]
pub fn verify_grid_placement(cells: &[PlacedCell], die_w: u32, die_h: u32) -> bool {
    if cells.len() > MAX_CELLS {
        return false;
    }
    for (i, c) in cells.iter().enumerate() {
        if c.rect.w == 0 || c.rect.h == 0 {
            return false;
        }
        let Some(x2) = c.rect.x.checked_add(c.rect.w) else {
            return false;
        };
        let Some(y2) = c.rect.y.checked_add(c.rect.h) else {
            return false;
        };
        if x2 > die_w || y2 > die_h {
            return false;
        }
        if c.fixed && (c.rect.x, c.rect.y) != c.fixed_xy {
            return false;
        }
        for other in &cells[i + 1..] {
            if rects_overlap(c.rect, other.rect) {
                return false;
            }
        }
    }
    true
}

/// Benchmarks fail-closed CPU legality checking over `64` cells on a `32x32` die.
#[must_use]
pub fn run_place_legality_bench(iters: usize, warmup: usize) -> LatencySummary {
    let mut cells = Vec::with_capacity(64);
    for i in 0..64u32 {
        let x = (i % 8) * 3;
        let y = (i / 8) * 3;
        cells.push(PlacedCell {
            rect: TileRect { x, y, w: 2, h: 2 },
            fixed: i == 0,
            fixed_xy: (x, y),
        });
    }
    for _ in 0..warmup {
        let ok = verify_grid_placement(black_box(&cells), 32, 32);
        debug_assert!(ok);
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok = verify_grid_placement(black_box(&cells), 32, 32);
        samples.push(t0.elapsed().as_nanos() as u64);
        debug_assert!(black_box(ok));
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Programmable interconnect point (PIP) used by a routed net.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoutePip {
    /// Net identifier owning this PIP.
    pub net_id: u32,
    /// Unique routing-resource index.
    pub pip_id: u32,
    /// Whether this PIP belongs to a dedicated clock tree.
    pub is_clock: bool,
}

/// Fail-closed CPU routing DRC verifier: rejects shared PIPs between distinct
/// nets (short circuits) and mixed clock/signal PIP ownership on the same ID.
#[must_use]
pub fn verify_route_drc(pips: &[RoutePip], max_pip_id: u32) -> bool {
    for (i, p) in pips.iter().enumerate() {
        if p.pip_id >= max_pip_id {
            return false;
        }
        for q in &pips[i + 1..] {
            if p.pip_id == q.pip_id && (p.net_id != q.net_id || p.is_clock != q.is_clock) {
                return false;
            }
        }
    }
    true
}

/// Benchmarks CPU routing DRC verification across `192` PIP hops (`64` nets).
#[must_use]
pub fn run_route_drc_bench(iters: usize, warmup: usize) -> LatencySummary {
    let mut pips = Vec::with_capacity(192);
    for net in 0..64u32 {
        for hop in 0..3u32 {
            pips.push(RoutePip {
                net_id: net,
                pip_id: net * 4 + hop,
                is_clock: net == 0,
            });
        }
    }
    for _ in 0..warmup {
        let ok = verify_route_drc(black_box(&pips), 512);
        debug_assert!(ok);
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok = verify_route_drc(black_box(&pips), 512);
        samples.push(t0.elapsed().as_nanos() as u64);
        debug_assert!(black_box(ok));
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Inclusive-start, length-bounded frame range for PR/DFX isolation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRange {
    /// Starting configuration frame address.
    pub start: u32,
    /// Number of consecutive frames (`>= 1`).
    pub count: u32,
}

/// Checks that a reconfigurable partition write range does not overlap the
/// locked static region `[static_range.start, start+count)` and does not
/// overflow `u32` or exceed [`MAX_STATIC_FRAMES`].
#[must_use]
pub const fn verify_dfx_frame_isolation(static_range: FrameRange, write_range: FrameRange) -> bool {
    if static_range.count == 0 || write_range.count == 0 {
        return false;
    }
    let Some(s_end) = static_range.start.checked_add(static_range.count) else {
        return false;
    };
    let Some(w_end) = write_range.start.checked_add(write_range.count) else {
        return false;
    };
    if s_end > MAX_STATIC_FRAMES || w_end > MAX_STATIC_FRAMES {
        return false;
    }
    w_end <= static_range.start || write_range.start >= s_end
}

/// Benchmarks PR/DFX frame-isolation validation across `64` candidate writes.
#[must_use]
pub fn run_dfx_isolation_bench(iters: usize, warmup: usize) -> LatencySummary {
    let locked = FrameRange {
        start: 0,
        count: 4096,
    };
    let writes: Vec<FrameRange> = (0..64u32)
        .map(|i| FrameRange {
            start: 4096 + i * 64,
            count: 32,
        })
        .collect();
    let check_all = || {
        let mut ok = true;
        for &w in &writes {
            ok &= verify_dfx_frame_isolation(black_box(locked), black_box(w));
        }
        ok
    };
    for _ in 0..warmup {
        debug_assert!(check_all());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok = check_all();
        samples.push(t0.elapsed().as_nanos() as u64);
        debug_assert!(black_box(ok));
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legality_drc_and_dfx_reject_violations() {
        let ok = [
            PlacedCell {
                rect: TileRect {
                    x: 0,
                    y: 0,
                    w: 2,
                    h: 2,
                },
                fixed: true,
                fixed_xy: (0, 0),
            },
            PlacedCell {
                rect: TileRect {
                    x: 2,
                    y: 0,
                    w: 2,
                    h: 2,
                },
                fixed: false,
                fixed_xy: (0, 0),
            },
        ];
        assert!(verify_grid_placement(&ok, 8, 8));
        let mut overlap = ok;
        overlap[1].rect.x = 1;
        assert!(!verify_grid_placement(&overlap, 8, 8));

        let bad_pips = [
            RoutePip {
                net_id: 1,
                pip_id: 7,
                is_clock: false,
            },
            RoutePip {
                net_id: 2,
                pip_id: 7,
                is_clock: false,
            },
        ];
        assert!(!verify_route_drc(&bad_pips, 16));

        let static_r = FrameRange {
            start: 0,
            count: 100,
        };
        assert!(verify_dfx_frame_isolation(
            static_r,
            FrameRange {
                start: 100,
                count: 16
            }
        ));
        assert!(!verify_dfx_frame_isolation(
            static_r,
            FrameRange {
                start: 99,
                count: 16
            }
        ));
        assert!(!verify_dfx_frame_isolation(
            static_r,
            FrameRange {
                start: u32::MAX,
                count: 1
            }
        ));
    }
}
