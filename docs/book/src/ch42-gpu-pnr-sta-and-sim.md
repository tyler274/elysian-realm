# Chapter 42. GPU-Accelerated P&R, MCMM STA, Formal LEC, and Timing Simulation (`M25`/`M26`)

Wave 85 completes the `M25` pure-Rust EDA simulation and formal-equivalence stack (`DAB-1439`, `DAB-1440`), implements the `M26` GPU-accelerated placement, routing, multi-corner static timing analysis, and partial-reconfiguration (PR/DFX) floorplanning engines (`DAB-1441` through `DAB-1444`), and pairs them with independent adversarial auditing (`85G-PT`).

## 42.1 Dual-Engine Simulation & Formal Hardware Verification (`M25`)

- **Timing & compiled simulator (`85A`, `DAB-1439`)**: `crates/elysian-sim` implements IEEE 4-state (`0`/`1`/`X`/`Z`) logic and tri-state resolution, bounded `SDF` `min:typ:max` parsing, topological DAG levelization (rejecting combinational loops), delta-cycle event simulation with oscillation caps, two-phase compiled cycle simulation, and bounded VCD / framed binary `ELYFST01` trace emission.
- **Formal hardware verification & LEC (`85B`, `DAB-1440`)**: `crates/elysian-hw-formal` provides a clean-room iterative CDCL SAT solver with independent model checking, bounded model checking (BMC) with simulated counterexample verification, bounded PDR/IC3 frame solving, combinational XOR miter and sequential `k`-induction LEC, and injection-sanitized Verus/Lean 4 obligation export.

## 42.2 Fail-Closed GPU-Accelerated P&R, STA, and PR/DFX (`M26`)

A core assurance rule across `M26` is that untrusted GPU proposals never bypass CPU verification:

- **Placement & legalizer (`85C`, `DAB-1441`)**: `crates/elysian-pnr-place` defines a `VK_KHR_cooperative_matrix` kernel contract with deterministic CPU analytical/electrostatic fallback and a fail-closed CPU legality verifier checking die bounds, site-type matching, fixed-pin locks, pairwise non-overlap, and clock-region capacity.
- **BVH-accelerated routing & DRC (`85D`, `DAB-1442`)**: `crates/elysian-pnr-route` pairs a `VK_KHR_ray_query` 3D routing-grid BVH interface with a CPU PathFinder fallback and fail-closed DRC checking (zero short circuits, clock-tree isolation, full net connectivity).
- **MCMM STA (`85E`, `DAB-1443`)**: `crates/elysian-sta` implements bounded iterative `SDC`/`XDC` parsing, cycle-rejecting Kahn DAG timing propagation (`WNS`/`TNS`/`WHS`/`THS`), checked `nW` power modeling, and `SDF` 3.0 export.
- **PR/DFX floorplanning & frame isolation (`85F`, `DAB-1444`)**: `crates/elysian-pnr-dfx` enforces static-region locking, partition-pin boundary routing, and overflow-safe frame-range disjointness proofs.

## 42.3 Independent Purple-Team Audit (`85G-PT`)

`crates/elysian-pnr-sta-audit` tests poisoned GPU placement/routing outputs, PR/DFX static-frame escapes, malformed `SDF`/`SDC`/trace DoS inputs, and solver soundness guards across `85A` through `85F`.

## 42.4 Zen 5 Benchmark Summary (`85G-Perf/Book`)

Full data and the `#4318` 4-point Security-Invariant Preservation Audit live in [M25/M26 Zen 5 Benchmarks](../../benchmarks/m25-m26-pnr-sta-zen5.md) (`AMD Ryzen 9 9950X3D`, `Linux 7.3.8 x86_64`, `--release`, `n = 5,000`):

| Stage | `p50` | `p95` | `p99` | Budget (`10 ms`) |
| --- | ---: | ---: | ---: | --- |
| `sim_4state_64x16_5k` | `460 ns` | `520 ns` | `600 ns` | PASS |
| `lec_miter_6in_5k` | `20 ns` | `20 ns` | `30 ns` | PASS |
| `place_legality_64c_5k` | `1,150 ns` | `1,430 ns` | `1,770 ns` | PASS |
| `route_drc_192p_5k` | `9,080 ns` | `10,520 ns` | `14,570 ns` | PASS |
| `sta_mcmm_2x64_5k` | `140 ns` | `230 ns` | `270 ns` | PASS |
| `dfx_isolation_64w_5k` | `40 ns` | `50 ns` | `50 ns` | PASS |

External GPL oracles (`verilator`, `iverilog`, `ghdl`, `sby`, `eqy`, `nextpnr-xilinx`, `sta`) and live Vulkan `cooperative_matrix` / `ray_query` dispatch remain honestly tagged `[env-blocked]` on this host (RTX 4090 `620.85.02` detected via `nvidia-smi`).
