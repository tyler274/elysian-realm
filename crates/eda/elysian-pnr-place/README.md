# elysian-pnr-place

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` FPGA analytical placement, electrostatic legalization, and fail-closed CPU legality verifier (`DAB-1441`, `M26.1`).

Defines the CUDA-over-Vulkan and `VK_KHR_cooperative_matrix` kernel contract for untrusted GPU placement acceleration, pairs it with a deterministic Q16.16 pure-CPU analytical placer and electrostatic spreader, and gates every placement proposal (GPU or CPU) behind a formally modeled, fail-closed CPU legality checker.

## Responsibilities

- **Placement Model & IEEE-754 Sanitizer (`model`)**: Bounded grid/site/clock-region/netlist types, overflow-safe geometry predicates (`coord_in_bounds`, `rects_overlap`, `slots_conflict`, `region_within_capacity`), and a pure integer bit-level IEEE-754 `f32` to Q16.16 decoder rejecting NaN, Inf, negative, and out-of-range GPU outputs.
- **Fail-Closed CPU Legality Checker & Legalizer (`legalizer`)**: Verifies exact cell bijection (no missing, duplicate, or unknown cells), grid bounds, site existence and type match, multi-slot capacity and zero footprint overlap, fixed-pin immutability, clock-region membership and capacity, and overflow-safe HPWL. Provides deterministic priority-ordered discrete legalization with guaranteed post-check verification.
- **GPU Kernel Contract & Dispatch Gate (`gpu_contract`)**: Defines `CoopMatrixTile`, `KernelContract`, `MatrixPlacementBackend`, honest `BackendStatus::HardwareBlocked` reporting when physical GPU hardware is absent, `DeterministicMockGpuBackend` for poison testing, and the lock-free absorbing single-word `AtomicPlacementGate`.
- **Analytical Placer & Fallback Pipeline (`placer`)**: Deterministic Q16.16 barycenter wirelength pull and charge-density electrostatic spreading with automatic fail-closed fallback to CPU placement when a GPU backend is unavailable or submits poisoned outputs.

## Verification

- Host tests: `cargo test --locked -p elysian-pnr-place --target x86_64-unknown-linux-gnu`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-pnr-place --target x86_64-unknown-linux-gnu --lib loom_tests`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-pnr-place --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-pnr-place/Cargo.toml --solver cadical --output-format=terse -j`
- Verus (standalone): `verus formal/verus/w85c_pnr_place.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
