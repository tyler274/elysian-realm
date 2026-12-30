//! Pure-safe `#![no_std]` (`+ alloc`) GPU/CPU analytical FPGA placer,
//! electrostatic legalizer, and fail-closed CPU legality verifier
//! (`DAB-1441`, `M26.1`).
//!
//! GPU backends implementing [`MatrixPlacementBackend`] (CUDA-over-Vulkan or
//! `VK_KHR_cooperative_matrix`) are treated as strictly untrusted proposers:
//! every output passes IEEE-754 bit sanitization and the fail-closed CPU
//! legality verifier [`verify_placement`] before acceptance.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod gpu_contract;
pub mod legalizer;
pub mod model;
pub mod placer;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use gpu_contract::{
    AtomicPlacementGate, BackendKind, BackendStatus, BackendUsed, CoopMatrixElementType,
    CoopMatrixTile, DeterministicMockGpuBackend, GATE_REVOKED_BIT, GpuRawProposal, KernelContract,
    MAX_IN_FLIGHT_JOBS, MAX_TILE_DIM, MatrixPlacementBackend, MockPoisonMode,
    decode_and_sanitize_gpu_proposal, validate_kernel_contract,
};
pub use legalizer::{LegalitySummary, compute_hpwl, legalize_to_grid, verify_placement};
pub use model::{
    CellSpec, ClockRegionSpec, GridSite, MAX_CELL_FOOTPRINT, MAX_CELLS, MAX_GRID_DIM, MAX_NETS,
    MAX_PINS_PER_NET, MAX_REGIONS, MAX_SLOTS_PER_SITE, NetSpec, Netlist, PlacedCell,
    PlacementError, PlacementGrid, PlacementResult, Q16_ONE, SiteKind, SlotFootprint, TileRect,
    coord_in_bounds, decode_finite_gpu_coord_q16, fixed_pin_preserved, rects_overlap,
    region_within_capacity, site_kind_matches, slots_conflict, validate_grid, validate_netlist,
};
pub use placer::{PlacerConfig, compute_analytical_targets, place_with_backend};
