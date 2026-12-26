# elysian-pnr-dfx

Pure-safe (`#![forbid(unsafe_code)]`, zero external runtime dependencies) Partial Reconfiguration (PR/DFX) floorplanner, static-locking incremental P&R engine, partition-pin (PPLOC) boundary router, and frame-isolation verifier (`DAB-1444`, `M26.4`).

## Modules

- `floorplan`: clock-region-aligned RP pblock validation, frame-span alignment, static-vs-RP and pairwise RP disjointness in both 2D tile space and 1D configuration frame space.
- `static_lock`: immutable static cell, PIP, and frame lock table with monotonic epochs, FNV-1a static baseline checksums, decoupler-gated frame writes, commit, and fail-closed rollback.
- `pploc`: directional partition-pin perimeter routing rejecting bidirectional pins, interior placements, edge mismatches, coordinate collisions, and unclamped `RpToStatic` outputs.
- `state`: lock-free 64-bit `AtomicDfxPartitionState` latch (with Loom DPOR verification) enforcing decoupled mutation and fail-closed `Faulted` recovery.

## Verification

- Formal Verus frame-isolation proof: `formal/verus/w85f_pnr_dfx.rs`
- Proof manifest drop-in: `formal/proof-manifest.d/w85f-pnr-dfx.toml`
- Kani bounded CBMC harnesses (zero `kani::assume`): `src/kani_proofs.rs`
- Loom DPOR concurrency tests: `src/loom_tests.rs`
- Host & Miri tests: `tests/dfx_tests.rs`
