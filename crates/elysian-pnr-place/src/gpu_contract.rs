//! CUDA-over-Vulkan / `VK_KHR_cooperative_matrix` kernel contract, untrusted
//! GPU proposal sanitization, deterministic mock backend, and lock-free
//! absorbing dispatch gate (`DAB-1441`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::model::{
    MAX_CELLS, Netlist, PlacedCell, PlacementError, PlacementGrid, decode_finite_gpu_coord_q16,
};

/// Maximum cooperative-matrix tile edge length accepted by the kernel contract.
pub const MAX_TILE_DIM: u32 = 64;
/// Maximum concurrent in-flight backend dispatches tracked by [`AtomicPlacementGate`].
pub const MAX_IN_FLIGHT_JOBS: u64 = 64;
/// Absorbing revocation bit stored in bit 63 of [`AtomicPlacementGate`].
pub const GATE_REVOKED_BIT: u64 = 1u64 << 63;

const IN_FLIGHT_MASK: u64 = 0xFFFF_FFFF;
const EPOCH_SHIFT: u32 = 32;
const EPOCH_MASK: u64 = 0x7FFF_FFFF;

/// Element precision advertised for `VK_KHR_cooperative_matrix` tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoopMatrixElementType {
    /// IEEE-754 binary16.
    Fp16,
    /// Brain floating point 16.
    Bf16,
    /// IEEE-754 binary32.
    Fp32,
    /// Signed 8-bit integer tensor engine tile.
    Int8,
}

/// Matrix tile geometry required by a cooperative-matrix placement kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoopMatrixTile {
    /// Tile rows (`M`).
    pub m: u32,
    /// Tile columns (`N`).
    pub n: u32,
    /// Inner contraction dimension (`K`).
    pub k: u32,
    /// Matrix element precision.
    pub element_type: CoopMatrixElementType,
}

/// Contract negotiated before dispatching work to a GPU placement backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelContract {
    /// Protocol revision (`1` for current contract).
    pub api_version: u32,
    /// Cooperative-matrix tile shape.
    pub tile: CoopMatrixTile,
    /// Maximum cells submitted in one dispatch (`1..=MAX_CELLS`).
    pub max_cells: usize,
    /// Maximum solver iterations executed per dispatch (`>= 1`).
    pub max_iterations: u32,
    /// Whether `VK_KHR_cooperative_matrix` is requested.
    pub enable_cooperative_matrix: bool,
    /// Whether CUDA-over-Vulkan tensor cores are requested.
    pub enable_tensor_cores: bool,
}

/// Validates a [`KernelContract`] before dispatch.
pub const fn validate_kernel_contract(contract: &KernelContract) -> Result<(), PlacementError> {
    if contract.api_version != 1 {
        return Err(PlacementError::InvalidKernelContract);
    }
    if contract.max_cells == 0 || contract.max_cells > MAX_CELLS || contract.max_iterations == 0 {
        return Err(PlacementError::InvalidKernelContract);
    }
    let t = contract.tile;
    if t.m == 0
        || t.n == 0
        || t.k == 0
        || t.m > MAX_TILE_DIM
        || t.n > MAX_TILE_DIM
        || t.k > MAX_TILE_DIM
    {
        return Err(PlacementError::InvalidKernelContract);
    }
    Ok(())
}

/// Compute backend class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// Pure-CPU deterministic analytical fallback.
    CpuFallback,
    /// Vulkan compute / `VK_KHR_cooperative_matrix`.
    VulkanCoopMatrix,
    /// CUDA-over-Vulkan tensor-core backend.
    CudaOverVulkan,
}

/// Runtime availability status reported by a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendStatus {
    /// Backend is ready to accept proposals.
    Available,
    /// Physical GPU hardware is absent in this environment (`[hardware-blocked]`).
    HardwareBlocked,
    /// Backend previously faulted or was quarantined.
    Poisoned,
}

/// Identifies which backend path produced the accepted verified placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendUsed {
    /// Direct pure-CPU analytical placement and legalization.
    CpuAnalytical,
    /// GPU proposal accepted after passing sanitization and CPU legality check.
    GpuAcceptedAfterCpuVerify,
    /// GPU proposal failed or was poisoned; CPU fallback verified and accepted.
    CpuFallbackFromGpuError,
}

/// Raw untrusted output emitted by a GPU placement kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuRawProposal {
    /// Cell IDs matching the netlist.
    pub cell_ids: Vec<u32>,
    /// Proposed X coordinates encoded as raw IEEE-754 `f32` bits.
    pub x_f32_bits: Vec<u32>,
    /// Proposed Y coordinates encoded as raw IEEE-754 `f32` bits.
    pub y_f32_bits: Vec<u32>,
    /// Optional pre-legalized discrete coordinates still subject to full CPU verification.
    pub discrete_hint: Option<Vec<PlacedCell>>,
}

/// Trait implemented by GPU matrix-engine placement backends (or mocks).
pub trait MatrixPlacementBackend {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;
    /// Backend class.
    fn kind(&self) -> BackendKind;
    /// Current runtime status.
    fn status(&self) -> BackendStatus;
    /// Computes an untrusted raw placement proposal.
    fn propose(
        &self,
        grid: &PlacementGrid,
        netlist: &Netlist,
        contract: &KernelContract,
    ) -> Result<GpuRawProposal, PlacementError>;
}

/// Fault-injection modes supported by [`DeterministicMockGpuBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockPoisonMode {
    /// Emit valid finite coordinates targeting the lower-left corner.
    Clean,
    /// Emit IEEE-754 NaN in the first X coordinate.
    NanCoord,
    /// Emit IEEE-754 +Inf in the first Y coordinate.
    InfCoord,
    /// Emit out-of-range coordinate past grid bounds.
    OutOfBoundsCoord,
    /// Emit discrete hint placing two cells onto the same site and slot.
    DiscreteOverlap,
    /// Emit discrete hint moving the first fixed cell.
    DiscreteMoveFixed,
    /// Report `[hardware-blocked]` GPU absence.
    HardwareBlocked,
    /// Report a poisoned backend fault.
    BackendFault,
}

/// Deterministic mock GPU backend used to exercise acceptance, poisoning, and
/// fail-closed CPU fallback without physical RTX hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicMockGpuBackend {
    /// Behavior mode controlling whether output is clean or poisoned.
    pub mode: MockPoisonMode,
}

impl MatrixPlacementBackend for DeterministicMockGpuBackend {
    fn name(&self) -> &'static str {
        "mock-vk-coop-matrix"
    }

    fn kind(&self) -> BackendKind {
        BackendKind::VulkanCoopMatrix
    }

    fn status(&self) -> BackendStatus {
        match self.mode {
            MockPoisonMode::HardwareBlocked => BackendStatus::HardwareBlocked,
            MockPoisonMode::BackendFault => BackendStatus::Poisoned,
            _ => BackendStatus::Available,
        }
    }

    fn propose(
        &self,
        grid: &PlacementGrid,
        netlist: &Netlist,
        contract: &KernelContract,
    ) -> Result<GpuRawProposal, PlacementError> {
        validate_kernel_contract(contract)?;
        match self.mode {
            MockPoisonMode::HardwareBlocked => return Err(PlacementError::GpuBackendUnavailable),
            MockPoisonMode::BackendFault => return Err(PlacementError::GpuBackendPoisoned),
            _ => {}
        }

        let n = netlist.cells.len();
        let mut cell_ids = Vec::with_capacity(n);
        let mut x_bits = Vec::with_capacity(n);
        let mut y_bits = Vec::with_capacity(n);
        for (i, cell) in netlist.cells.iter().enumerate() {
            cell_ids.push(cell.id);
            let x = if cell.fixed {
                cell.fixed_x
            } else {
                (i as u32) % grid.width.max(1)
            };
            let y = if cell.fixed {
                cell.fixed_y
            } else {
                ((i as u32) / grid.width.max(1)) % grid.height.max(1)
            };
            x_bits.push((x as f32).to_bits());
            y_bits.push((y as f32).to_bits());
        }

        let mut discrete_hint = None;
        match self.mode {
            MockPoisonMode::Clean => {}
            MockPoisonMode::NanCoord if !x_bits.is_empty() => {
                x_bits[0] = f32::NAN.to_bits();
            }
            MockPoisonMode::InfCoord if !y_bits.is_empty() => {
                y_bits[0] = f32::INFINITY.to_bits();
            }
            MockPoisonMode::OutOfBoundsCoord if !x_bits.is_empty() => {
                x_bits[0] = ((grid.width.saturating_add(10)) as f32).to_bits();
            }
            MockPoisonMode::DiscreteOverlap if n >= 2 => {
                // Place all cells onto distinct fallback coordinates except force
                // the first two cells of the same kind onto the exact same site/slot.
                let mut d: Vec<PlacedCell> = netlist
                    .cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| PlacedCell {
                        cell_id: c.id,
                        x: if c.fixed {
                            c.fixed_x
                        } else {
                            (i as u32) % grid.width.max(1)
                        },
                        y: if c.fixed {
                            c.fixed_y
                        } else {
                            ((i as u32) / grid.width.max(1)) % grid.height.max(1)
                        },
                        slot: if c.fixed { c.fixed_slot } else { 0 },
                    })
                    .collect();
                let mut pair = None;
                for i in 0..n {
                    for j in (i + 1)..n {
                        if !netlist.cells[i].fixed
                            && !netlist.cells[j].fixed
                            && netlist.cells[i].kind == netlist.cells[j].kind
                        {
                            pair = Some((i, j));
                            break;
                        }
                    }
                    if pair.is_some() {
                        break;
                    }
                }
                let (a, b) = pair.unwrap_or((0, 1));
                let target_site = grid
                    .sites
                    .iter()
                    .find(|s| s.kind == netlist.cells[a].kind)
                    .copied();
                if let Some(site) = target_site {
                    d[a].x = site.x;
                    d[a].y = site.y;
                    d[a].slot = 0;
                    d[b].x = site.x;
                    d[b].y = site.y;
                    d[b].slot = 0;
                } else {
                    d[b].x = d[a].x;
                    d[b].y = d[a].y;
                    d[b].slot = d[a].slot;
                }
                discrete_hint = Some(d);
            }
            MockPoisonMode::DiscreteMoveFixed => {
                let d: Vec<PlacedCell> = netlist
                    .cells
                    .iter()
                    .map(|c| {
                        if c.fixed {
                            let new_x = if c.fixed_x + 1 < grid.width {
                                c.fixed_x + 1
                            } else {
                                c.fixed_x.saturating_sub(1)
                            };
                            PlacedCell {
                                cell_id: c.id,
                                x: new_x,
                                y: c.fixed_y,
                                slot: c.fixed_slot,
                            }
                        } else {
                            PlacedCell {
                                cell_id: c.id,
                                x: 0,
                                y: 0,
                                slot: 0,
                            }
                        }
                    })
                    .collect();
                discrete_hint = Some(d);
            }
            _ => {}
        }

        Ok(GpuRawProposal {
            cell_ids,
            x_f32_bits: x_bits,
            y_f32_bits: y_bits,
            discrete_hint,
        })
    }
}

/// Validates cell bijection and converts raw IEEE-754 GPU coordinates into
/// bounded Q16.16 targets aligned with `netlist.cells` order.
pub fn decode_and_sanitize_gpu_proposal(
    grid: &PlacementGrid,
    netlist: &Netlist,
    proposal: &GpuRawProposal,
) -> Result<Vec<(i32, i32)>, PlacementError> {
    let n = netlist.cells.len();
    if proposal.cell_ids.len() != n
        || proposal.x_f32_bits.len() != n
        || proposal.y_f32_bits.len() != n
    {
        return Err(PlacementError::LengthMismatch);
    }

    let idx_by_id: BTreeMap<u32, usize> = netlist
        .cells
        .iter()
        .enumerate()
        .map(|(i, c)| (c.id, i))
        .collect();
    let mut out: Vec<Option<(i32, i32)>> = vec![None; n];

    for i in 0..n {
        let cell_id = proposal.cell_ids[i];
        let &cell_idx = idx_by_id
            .get(&cell_id)
            .ok_or(PlacementError::UnknownPlacedCell)?;
        if out[cell_idx].is_some() {
            return Err(PlacementError::DuplicatePlacement);
        }
        let cell = &netlist.cells[cell_idx];
        let max_x = grid.width.saturating_sub(cell.width);
        let max_y = grid.height.saturating_sub(cell.height);
        let qx = decode_finite_gpu_coord_q16(proposal.x_f32_bits[i], max_x)?;
        let qy = decode_finite_gpu_coord_q16(proposal.y_f32_bits[i], max_y)?;
        out[cell_idx] = Some((qx, qy));
    }

    out.into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(PlacementError::MissingCell)
}

/// Single-word lock-free absorbing gate coordinating untrusted GPU dispatches
/// against abort/revocation (`bit 63 = GATE_REVOKED_BIT`, bits `32..=62` epoch,
/// bits `0..=31` in-flight dispatch count).
pub struct AtomicPlacementGate {
    state: AtomicU64,
}

impl Default for AtomicPlacementGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicPlacementGate {
    /// Creates a new unrevoked gate at epoch `0` with `0` in-flight dispatches.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a new unrevoked gate at epoch `0` with `0` in-flight dispatches.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the raw packed state word.
    #[must_use]
    pub fn snapshot(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Begins a dispatch if not revoked and below [`MAX_IN_FLIGHT_JOBS`],
    /// returning the epoch token that must match on commit.
    pub fn try_begin_dispatch(&self) -> Option<u32> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & GATE_REVOKED_BIT) != 0 {
                return None;
            }
            let in_flight = cur & IN_FLIGHT_MASK;
            if in_flight >= MAX_IN_FLIGHT_JOBS {
                return None;
            }
            let epoch = (cur >> EPOCH_SHIFT) & EPOCH_MASK;
            let next = (epoch << EPOCH_SHIFT) | (in_flight + 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(epoch as u32),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Marks one previously started dispatch complete.
    pub fn end_dispatch(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let in_flight = cur & IN_FLIGHT_MASK;
            if in_flight == 0 {
                return;
            }
            let revoked = cur & GATE_REVOKED_BIT;
            let epoch = (cur >> EPOCH_SHIFT) & EPOCH_MASK;
            let next = revoked | (epoch << EPOCH_SHIFT) | (in_flight - 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Checks that the gate has not been revoked and advances epoch on commit.
    pub fn try_commit_verified(&self, expected_epoch: u32) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & GATE_REVOKED_BIT) != 0 {
                return false;
            }
            let epoch = ((cur >> EPOCH_SHIFT) & EPOCH_MASK) as u32;
            if epoch != expected_epoch {
                return false;
            }
            let next_epoch = u64::from(epoch.wrapping_add(1)) & EPOCH_MASK;
            let in_flight = cur & IN_FLIGHT_MASK;
            let next = (next_epoch << EPOCH_SHIFT) | in_flight;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently revokes the gate (absorbing latch; never clears).
    pub fn revoke(&self) {
        self.state.fetch_or(GATE_REVOKED_BIT, Ordering::AcqRel);
    }

    /// Returns `true` only once the gate is revoked AND quiescent (`in_flight == 0`).
    #[must_use]
    pub fn can_reclaim(&self) -> bool {
        let s = self.state.load(Ordering::Acquire);
        (s & GATE_REVOKED_BIT) != 0 && (s & IN_FLIGHT_MASK) == 0
    }
}
