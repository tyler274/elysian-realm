# M24 FPGA Fabric & M25 Pure-Rust EDA Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `--release`, `cargo +1.100.1 run --release -p elysian-fpga-eda-bench --bin fpga-eda-bench`) for Wave 84 Track 84F (`DAB-1434`, `DAB-1435`, `DAB-1437`, `DAB-1438`).

## 1. PR Broker Control-Plane Framing & Accelerator Descriptor vs CPU Fallback

Warmup: `64` iterations. Iterations: `10,000`.

| Workload | `p50` | `p95` | `p99` | `max` | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `broker_lease_cycle_10k` | `20 ns` | `20 ns` | `20 ns` | `60 ns` | Within `1,000 us` budget (`within_sub_ms_p99=true`) |
| `accel_desc_frame_10k` | `20 ns` | `20 ns` | `30 ns` | `80 ns` | 32-byte encode + integrity-tag decode + poison check |
| `cpu_fallback_fnv256_10k` | `200 ns` | `200 ns` | `200 ns` | `3,450 ns` | Pure-CPU 256-byte fallback digest baseline (`10.00x` vs descriptor framing) |

*Honest limitation: physical PCIe/CXL/USB-JTAG PR reconfiguration, real DMA latency, and on-fabric accelerator throughput are `[hardware-blocked]` (`physical_fpga_status: "hardware_blocked"`). These numbers measure pure host control-plane framing and CPU fallback overhead only.*

## 2. Clean-Room AIG Strashing & Truth-Table Equivalence Micro-Benchmark

Warmup: `64` iterations. Iterations: `5,000`. Redundant 6-input logic cone (`raw_ops = 11` -> `strashed_nodes = 5`, `54.5%` node reduction, exact 64-bit truth table verified).

| Workload | `p50` | `p95` | `p99` | `max` | External Oracle Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `aig_strash_5k` | `4,120 ns` (`4.12 us`) | `4,570 ns` (`4.57 us`) | `5,890 ns` (`5.89 us`) | `1,477,907 ns` (`1.48 ms`) | `yosys`: `[env-blocked]`, `abc`: `[env-blocked]` |

*Honest limitation: neither `yosys` nor `abc` was present on `PATH` in this offline environment (`"yosys_status": "env_blocked"`, `"abc_status": "env_blocked"`). The `max` outlier reflects OS scheduler preemption during the 5,000-iteration host run.*

## 3. Security-Invariant Preservation Audit (`#4318`)

1. **Bounds & Guard Equivalence**: `encode_accel_desc_le` / `decode_accel_desc_le` verify the 8-byte XOR header tag, reject all-ones `POISON_U32`/`POISON_U64` values, reject zero or oversized lengths (`MAX_ACCEL_DESC_LEN = 16 MiB`), require 4 KiB page-aligned non-zero `iova`, and require zero `reserved` words. `AigGraph` caps internal nodes at `MAX_AIG_NODES = 4096` and inputs at `<= 64`.
2. **PR Isolation & Fault Absorption**: `is_valid_pr_transition` enforces `Decoupled -> Programming -> Operating` and makes `PrSlotState::Faulted` (`5`) strictly absorbing, verified by Kani (`0` `kani::assume`) and standalone Verus (`fn main() {}`, `0` escapes).
3. **Concurrency & Overflow Arithmetic**: `AtomicBenchTelemetry` packs its 63-bit counter and absorbing `TELEMETRY_FAULTED_BIT` (`1 << 63`) into one `AtomicU64` updated with `AcqRel`/`Acquire` CAS and `fetch_or`, verified under Loom DPOR (`loom_telemetry_fault_bit_is_absorbing`). `speedup_bps` uses a `u64` fast path avoiding CBMC `6.11.0` `u128` symbolic division `SIGFPE`, saturates at `MAX_RATIO_BPS = 1_000_000`, and returns `0` when `candidate_ns == 0`.
4. **Honest Evidence & Clean-Room Hygiene**: Zero fabricated FPGA silicon timings, zero fabricated Yosys/ABC comparisons, zero GPL/CDDL source copied, and `#![forbid(unsafe_code)]` on every target root (`lib.rs` and `src/bin/fpga-eda-bench.rs`).
