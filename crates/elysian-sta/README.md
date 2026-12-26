# elysian-sta

Clean-room `MIT OR Apache-2.0`, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
Multi-Corner Multi-Mode (MCMM) Static Timing Analysis (STA) engine for the
Elysian-Realm FPGA/EDA toolchain (`DAB-1443`, `[M26.3]`).

## Capabilities

- **Bounded `SDC`/`XDC` constraint parser (`sdc`)**: Iterative, zero-recursion,
  strictly bounded parser for `create_clock`, `set_input_delay`,
  `set_output_delay`, `set_clock_uncertainty`, `set_false_path`,
  `set_multicycle_path`, `set_max_delay`, `set_min_delay`, `set_load`, and
  `set_operating_conditions`. Uses exact integer picosecond/femtofarad scaling
  and rejects control bytes, command chaining, unbalanced delimiters, and
  oversized inputs.
- **MCMM timing graph and slack propagation (`graph`)**: Iterative Kahn
  topological sort (cycle-rejecting), checked integer arithmetic, late/early
  arrival and required propagation, setup/hold slack (`WNS`, `TNS`, `WHS`,
  `THS`), bounded critical-path extraction, and a fail-closed CPU verification
  gate (`verify_gpu_sta_result`) that rejects tampered or poisoned GPU offload
  results.
- **Dynamic, static, and internal power estimation (`power`)**: Checked `u128`
  integer power model (`nW` precision) across PVT corners and operating modes.
- **`SDF` 3.0 delay export (`sdf`)**: Deterministic, bounded, identifier-escaped
  IEEE-style `SDF` 3.0 `DELAYFILE` generator.
- **Lock-free monotonic job latch (`status`)**: Single-word `AtomicU64`
  epoch-tagged lifecycle latch with absorbing `Rejected` and `Failed` states.
- **Formal verification**: Standalone Verus proofs
  (`formal/verus/w85e_sta_mcmm.rs`, manifest
  `formal/proof-manifest.d/w85e-sta.toml`), zero-`kani::assume` Kani harnesses
  (`kani_proofs`), Loom DPOR tests (`loom_tests`), and Miri Tree Borrows checks.

## Hardware status

No GPU kernel driver is required to run deterministic CPU reference STA.
`GpuStubBackend` honestly reports `hardware_available() == false`, so GPU
offload paths remain `[hardware-blocked]` until a Vulkan/compute backend is
wired while the CPU verifier enforces exact slack parity.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL OpenSTA source code is
copied or linked.
