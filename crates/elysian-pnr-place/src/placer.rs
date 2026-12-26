//! Deterministic pure-CPU Q16.16 analytical placer, electrostatic density
//! spreader, and fail-closed GPU dispatch pipeline (`DAB-1441`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::gpu_contract::{
    AtomicPlacementGate, BackendStatus, BackendUsed, CoopMatrixElementType, CoopMatrixTile,
    KernelContract, MatrixPlacementBackend, decode_and_sanitize_gpu_proposal,
    validate_kernel_contract,
};
use crate::legalizer::{legalize_to_grid, verify_placement};
use crate::model::{
    Netlist, PlacementError, PlacementGrid, PlacementResult, Q16_ONE, validate_grid,
    validate_netlist,
};

/// Configuration governing analytical placement and GPU/CPU dispatch policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacerConfig {
    /// Maximum analytical wirelength/electrostatic iterations (`1..=256`).
    pub max_iterations: u32,
    /// Right-shift damping factor for barycenter pull step (for example, `1` = 0.5x step).
    pub wire_step_shift: u32,
    /// Electrostatic repulsion strength in Q16.16 units.
    pub charge_repulsion_q16: i32,
    /// Bin grid edge length used for electrostatic density estimation (`1..=16`).
    pub bin_dim: u32,
    /// Whether to invoke an available GPU backend before CPU analytical placement.
    pub prefer_gpu: bool,
    /// When `true`, fall back to CPU analytical placement on GPU error/poison.
    pub allow_cpu_fallback: bool,
    /// Cooperative-matrix kernel contract validated before GPU dispatch.
    pub kernel_contract: KernelContract,
}

impl Default for PlacerConfig {
    fn default() -> Self {
        Self {
            max_iterations: 8,
            wire_step_shift: 1,
            charge_repulsion_q16: Q16_ONE / 4,
            bin_dim: 4,
            prefer_gpu: true,
            allow_cpu_fallback: true,
            kernel_contract: KernelContract {
                api_version: 1,
                tile: CoopMatrixTile {
                    m: 16,
                    n: 16,
                    k: 16,
                    element_type: CoopMatrixElementType::Fp16,
                },
                max_cells: 4_096,
                max_iterations: 8,
                enable_cooperative_matrix: true,
                enable_tensor_cores: true,
            },
        }
    }
}

fn clamp_q16(val: i64, max_bound: u32) -> i32 {
    let hi = i64::from(max_bound) * i64::from(Q16_ONE);
    if val < 0 {
        0
    } else if val > hi {
        hi as i32
    } else {
        val as i32
    }
}

/// Computes deterministic Q16.16 continuous placement targets using weighted
/// net barycenter pull plus electrostatic charge-density repulsion over a
/// bounded `bin_dim x bin_dim` grid.
pub fn compute_analytical_targets(
    grid: &PlacementGrid,
    netlist: &Netlist,
    config: &PlacerConfig,
) -> Result<Vec<(i32, i32)>, PlacementError> {
    validate_grid(grid)?;
    validate_netlist(grid, netlist)?;

    let n = netlist.cells.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    let cx = (i64::from(grid.width) * i64::from(Q16_ONE)) / 2;
    let cy = (i64::from(grid.height) * i64::from(Q16_ONE)) / 2;
    let mut coords: Vec<(i32, i32)> = Vec::with_capacity(n);
    let mut idx_by_id: BTreeMap<u32, usize> = BTreeMap::new();

    for (idx, cell) in netlist.cells.iter().enumerate() {
        idx_by_id.insert(cell.id, idx);
        if cell.fixed {
            coords.push((
                (cell.fixed_x as i32).saturating_mul(Q16_ONE),
                (cell.fixed_y as i32).saturating_mul(Q16_ONE),
            ));
        } else {
            let max_x = grid.width.saturating_sub(cell.width);
            let max_y = grid.height.saturating_sub(cell.height);
            coords.push((clamp_q16(cx, max_x), clamp_q16(cy, max_y)));
        }
    }

    let iters = config.max_iterations.min(256);
    let shift = config.wire_step_shift.clamp(1, 8);
    let bin_dim = config.bin_dim.clamp(1, 16) as usize;
    let total_bins = bin_dim * bin_dim;
    let avg_charge = (n.max(1) as i64) / (total_bins as i64).max(1);

    let bin_of = |q_x: i32, q_y: i32| -> (usize, usize) {
        let bx = (((q_x.max(0) as i64) * (bin_dim as i64))
            / (i64::from(grid.width.max(1)) * i64::from(Q16_ONE)))
        .clamp(0, (bin_dim - 1) as i64) as usize;
        let by = (((q_y.max(0) as i64) * (bin_dim as i64))
            / (i64::from(grid.height.max(1)) * i64::from(Q16_ONE)))
        .clamp(0, (bin_dim - 1) as i64) as usize;
        (bx, by)
    };

    for _ in 0..iters {
        let mut sum_x: Vec<i128> = vec![0; n];
        let mut sum_y: Vec<i128> = vec![0; n];
        let mut sum_w: Vec<i128> = vec![0; n];

        for net in &netlist.nets {
            if net.pins.len() < 2 {
                continue;
            }
            let w = i128::from(net.weight.max(1));
            let mut net_sx = 0i128;
            let mut net_sy = 0i128;
            for &pin in &net.pins {
                let idx = idx_by_id[&pin];
                net_sx += i128::from(coords[idx].0);
                net_sy += i128::from(coords[idx].1);
            }
            let count = net.pins.len() as i128;
            let mean_x = net_sx / count;
            let mean_y = net_sy / count;
            for &pin in &net.pins {
                let idx = idx_by_id[&pin];
                sum_x[idx] += mean_x * w;
                sum_y[idx] += mean_y * w;
                sum_w[idx] += w;
            }
        }

        // Charge density accumulation for electrostatic spreading.
        let mut density: Vec<i64> = vec![0; total_bins];
        for &(qx, qy) in &coords {
            let (bx, by) = bin_of(qx, qy);
            density[by * bin_dim + bx] += 1;
        }

        let mut next_coords = coords.clone();
        for (idx, cell) in netlist.cells.iter().enumerate() {
            if cell.fixed {
                continue;
            }
            let (cur_x, cur_y) = coords[idx];
            let mut tx = i64::from(cur_x);
            let mut ty = i64::from(cur_y);

            if sum_w[idx] > 0 {
                let pull_x = (sum_x[idx] / sum_w[idx]) as i64;
                let pull_y = (sum_y[idx] / sum_w[idx]) as i64;
                tx += (pull_x - tx) >> shift;
                ty += (pull_y - ty) >> shift;
            }

            // Finite-difference electrostatic repulsion toward less-crowded bins.
            let (bx, by) = bin_of(cur_x, cur_y);
            let cur_d = density[by * bin_dim + bx];
            if cur_d > avg_charge && config.charge_repulsion_q16 > 0 {
                let left_d = if bx > 0 {
                    density[by * bin_dim + (bx - 1)]
                } else {
                    cur_d
                };
                let right_d = if bx + 1 < bin_dim {
                    density[by * bin_dim + (bx + 1)]
                } else {
                    cur_d
                };
                let down_d = if by > 0 {
                    density[(by - 1) * bin_dim + bx]
                } else {
                    cur_d
                };
                let up_d = if by + 1 < bin_dim {
                    density[(by + 1) * bin_dim + bx]
                } else {
                    cur_d
                };
                let rep = i64::from(config.charge_repulsion_q16);
                let grad_x = left_d - right_d;
                let grad_y = down_d - up_d;
                tx = tx.saturating_add(grad_x.saturating_mul(rep));
                ty = ty.saturating_add(grad_y.saturating_mul(rep));
            }

            let max_x = grid.width.saturating_sub(cell.width);
            let max_y = grid.height.saturating_sub(cell.height);
            next_coords[idx] = (clamp_q16(tx, max_x), clamp_q16(ty, max_y));
        }

        coords = next_coords;
    }

    Ok(coords)
}

/// Runs placement using an optional untrusted GPU backend gated behind
/// [`AtomicPlacementGate`], IEEE-754 sanitization, and [`verify_placement`],
/// falling back fail-closed to deterministic CPU analytical placement when
/// allowed by [`PlacerConfig::allow_cpu_fallback`].
pub fn place_with_backend(
    grid: &PlacementGrid,
    netlist: &Netlist,
    config: &PlacerConfig,
    gate: &AtomicPlacementGate,
    backend: Option<&dyn MatrixPlacementBackend>,
) -> Result<PlacementResult, PlacementError> {
    validate_grid(grid)?;
    validate_netlist(grid, netlist)?;
    validate_kernel_contract(&config.kernel_contract)?;

    let mut gpu_failed = false;
    let mut last_gpu_err: Option<PlacementError> = None;

    if config.prefer_gpu
        && let Some(b) = backend
    {
        match b.status() {
            BackendStatus::Available => {
                let Some(epoch) = gate.try_begin_dispatch() else {
                    return Err(PlacementError::GateRevoked);
                };
                let attempt = (|| -> Result<PlacementResult, PlacementError> {
                    let proposal = b.propose(grid, netlist, &config.kernel_contract)?;
                    let placements = if let Some(discrete) = proposal.discrete_hint {
                        // Direct discrete proposal from GPU: verify every invariant on CPU.
                        verify_placement(grid, netlist, &discrete)?;
                        discrete
                    } else {
                        let targets = decode_and_sanitize_gpu_proposal(grid, netlist, &proposal)?;
                        legalize_to_grid(grid, netlist, &targets)?
                    };
                    let summary = verify_placement(grid, netlist, &placements)?;
                    if !gate.try_commit_verified(epoch) {
                        return Err(PlacementError::GateRevoked);
                    }
                    Ok(PlacementResult {
                        placements,
                        hpwl: summary.hpwl,
                        backend: BackendUsed::GpuAcceptedAfterCpuVerify,
                        iterations: config.kernel_contract.max_iterations,
                    })
                })();
                gate.end_dispatch();
                match attempt {
                    Ok(res) => return Ok(res),
                    Err(PlacementError::GateRevoked) => return Err(PlacementError::GateRevoked),
                    Err(err) => {
                        gpu_failed = true;
                        last_gpu_err = Some(err);
                    }
                }
            }
            BackendStatus::HardwareBlocked => {
                gpu_failed = true;
                last_gpu_err = Some(PlacementError::GpuBackendUnavailable);
            }
            BackendStatus::Poisoned => {
                gpu_failed = true;
                last_gpu_err = Some(PlacementError::GpuBackendPoisoned);
            }
        }
    }

    if gpu_failed && !config.allow_cpu_fallback {
        return Err(last_gpu_err.unwrap_or(PlacementError::GpuBackendUnavailable));
    }

    let targets = compute_analytical_targets(grid, netlist, config)?;
    let placements = legalize_to_grid(grid, netlist, &targets)?;
    let summary = verify_placement(grid, netlist, &placements)?;
    Ok(PlacementResult {
        placements,
        hpwl: summary.hpwl,
        backend: if gpu_failed {
            BackendUsed::CpuFallbackFromGpuError
        } else {
            BackendUsed::CpuAnalytical
        },
        iterations: config.max_iterations.min(256),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu_contract::{DeterministicMockGpuBackend, MockPoisonMode};
    use crate::model::{CellSpec, ClockRegionSpec, GridSite, NetSpec, PlacedCell, SiteKind};

    fn sample_grid() -> PlacementGrid {
        let mut sites = Vec::new();
        for y in 0..4u32 {
            for x in 0..4u32 {
                let (kind, cap) = if x == 3 && y == 0 {
                    (SiteKind::Io, 1)
                } else if x == 3 && y == 3 {
                    (SiteKind::Dsp, 1)
                } else if x == 0 && y == 3 {
                    (SiteKind::Bram, 1)
                } else {
                    (SiteKind::Clb, 2)
                };
                sites.push(GridSite {
                    x,
                    y,
                    kind,
                    capacity: cap,
                    region_id: if y < 2 { 0 } else { 1 },
                });
            }
        }
        PlacementGrid {
            width: 4,
            height: 4,
            sites,
            regions: vec![
                ClockRegionSpec {
                    id: 0,
                    x0: 0,
                    y0: 0,
                    width: 4,
                    height: 2,
                    capacity: 6,
                },
                ClockRegionSpec {
                    id: 1,
                    x0: 0,
                    y0: 2,
                    width: 4,
                    height: 2,
                    capacity: 6,
                },
            ],
        }
    }

    fn sample_netlist() -> Netlist {
        Netlist {
            cells: vec![
                CellSpec {
                    id: 1,
                    kind: SiteKind::Io,
                    width: 1,
                    height: 1,
                    weight: 4,
                    fixed: true,
                    fixed_x: 3,
                    fixed_y: 0,
                    fixed_slot: 0,
                },
                CellSpec {
                    id: 2,
                    kind: SiteKind::Clb,
                    width: 1,
                    height: 1,
                    weight: 2,
                    fixed: false,
                    fixed_x: 0,
                    fixed_y: 0,
                    fixed_slot: 0,
                },
                CellSpec {
                    id: 3,
                    kind: SiteKind::Clb,
                    width: 1,
                    height: 1,
                    weight: 2,
                    fixed: false,
                    fixed_x: 0,
                    fixed_y: 0,
                    fixed_slot: 0,
                },
                CellSpec {
                    id: 4,
                    kind: SiteKind::Dsp,
                    width: 1,
                    height: 1,
                    weight: 1,
                    fixed: false,
                    fixed_x: 0,
                    fixed_y: 0,
                    fixed_slot: 0,
                },
            ],
            nets: vec![
                NetSpec {
                    id: 10,
                    weight: 2,
                    pins: vec![1, 2, 3],
                },
                NetSpec {
                    id: 11,
                    weight: 1,
                    pins: vec![3, 4],
                },
            ],
        }
    }

    #[test]
    fn cpu_analytical_and_clean_gpu_accept_verified_placements() {
        let grid = sample_grid();
        let netlist = sample_netlist();
        let cfg = PlacerConfig::default();
        let gate = AtomicPlacementGate::new();

        let cpu_res = place_with_backend(&grid, &netlist, &cfg, &gate, None).unwrap();
        assert_eq!(cpu_res.backend, BackendUsed::CpuAnalytical);
        verify_placement(&grid, &netlist, &cpu_res.placements).unwrap();

        let mock_clean = DeterministicMockGpuBackend {
            mode: MockPoisonMode::Clean,
        };
        let gpu_res = place_with_backend(&grid, &netlist, &cfg, &gate, Some(&mock_clean)).unwrap();
        assert_eq!(gpu_res.backend, BackendUsed::GpuAcceptedAfterCpuVerify);
        verify_placement(&grid, &netlist, &gpu_res.placements).unwrap();
    }

    #[test]
    fn poisoned_gpu_proposals_rejected_and_fall_back_fail_closed() {
        let grid = sample_grid();
        let netlist = sample_netlist();
        let gate = AtomicPlacementGate::new();

        for (mode, expected_err) in [
            (MockPoisonMode::NanCoord, PlacementError::NonFiniteGpuOutput),
            (MockPoisonMode::InfCoord, PlacementError::NonFiniteGpuOutput),
            (
                MockPoisonMode::OutOfBoundsCoord,
                PlacementError::GpuOutputOutOfRange,
            ),
            (
                MockPoisonMode::DiscreteOverlap,
                PlacementError::OverlapOrCapacityExceeded,
            ),
            (
                MockPoisonMode::DiscreteMoveFixed,
                PlacementError::FixedPinMoved,
            ),
            (
                MockPoisonMode::HardwareBlocked,
                PlacementError::GpuBackendUnavailable,
            ),
            (
                MockPoisonMode::BackendFault,
                PlacementError::GpuBackendPoisoned,
            ),
        ] {
            let backend = DeterministicMockGpuBackend { mode };

            let strict_cfg = PlacerConfig {
                allow_cpu_fallback: false,
                ..PlacerConfig::default()
            };
            let err = place_with_backend(&grid, &netlist, &strict_cfg, &gate, Some(&backend))
                .unwrap_err();
            assert_eq!(err, expected_err, "mode {mode:?}");

            let fallback_cfg = PlacerConfig::default();
            let res =
                place_with_backend(&grid, &netlist, &fallback_cfg, &gate, Some(&backend)).unwrap();
            assert_eq!(res.backend, BackendUsed::CpuFallbackFromGpuError);
            verify_placement(&grid, &netlist, &res.placements).unwrap();
        }
    }

    #[test]
    fn verifier_catches_overlap_fixed_move_type_mismatch_and_region_overflow() {
        let grid = sample_grid();
        let netlist = sample_netlist();

        // Fixed cell moved.
        let moved = vec![
            PlacedCell {
                cell_id: 1,
                x: 0,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 2,
                x: 1,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 3,
                x: 2,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 4,
                x: 3,
                y: 3,
                slot: 0,
            },
        ];
        assert_eq!(
            verify_placement(&grid, &netlist, &moved),
            Err(PlacementError::FixedPinMoved)
        );

        // Exact slot overlap between two movable CLB cells.
        let overlap = vec![
            PlacedCell {
                cell_id: 1,
                x: 3,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 2,
                x: 1,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 3,
                x: 1,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 4,
                x: 3,
                y: 3,
                slot: 0,
            },
        ];
        assert_eq!(
            verify_placement(&grid, &netlist, &overlap),
            Err(PlacementError::OverlapOrCapacityExceeded)
        );

        // Site type mismatch (DSP placed on CLB).
        let mismatch = vec![
            PlacedCell {
                cell_id: 1,
                x: 3,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 2,
                x: 1,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 3,
                x: 2,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 4,
                x: 0,
                y: 0,
                slot: 0,
            },
        ];
        assert_eq!(
            verify_placement(&grid, &netlist, &mismatch),
            Err(PlacementError::SiteTypeMismatch)
        );

        // Clock region capacity overflow (set region 0 capacity to 2 for 3 cells).
        let mut tight_grid = grid.clone();
        tight_grid.regions[0].capacity = 2;
        let region_over = vec![
            PlacedCell {
                cell_id: 1,
                x: 3,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 2,
                x: 1,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 3,
                x: 2,
                y: 0,
                slot: 0,
            },
            PlacedCell {
                cell_id: 4,
                x: 3,
                y: 3,
                slot: 0,
            },
        ];
        assert_eq!(
            verify_placement(&tight_grid, &netlist, &region_over),
            Err(PlacementError::ClockRegionCapacityExceeded)
        );
    }

    #[test]
    fn revoked_gate_rejects_gpu_dispatch() {
        let grid = sample_grid();
        let netlist = sample_netlist();
        let gate = AtomicPlacementGate::new();
        gate.revoke();
        assert!(gate.can_reclaim());
        let backend = DeterministicMockGpuBackend {
            mode: MockPoisonMode::Clean,
        };
        assert_eq!(
            place_with_backend(
                &grid,
                &netlist,
                &PlacerConfig::default(),
                &gate,
                Some(&backend)
            ),
            Err(PlacementError::GateRevoked)
        );
    }
}
