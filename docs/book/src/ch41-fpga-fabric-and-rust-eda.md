# Chapter 41. FPGA Fabric Transport, Accelerator Offload, and Pure-Rust EDA (`M24`/`M25`)

Wave 84 extends the `M24` FPGA/MPSoC architecture into discrete fabric transport and runtime offload pipelines (`DAB-1434`, `DAB-1435`), launches the clean-room `M25` pure-Rust EDA frontend and synthesis stack (`DAB-1437`, `DAB-1438`), and adds adversarial fabric/parser security auditing (`DAB-1436`).

## 41.1 Discrete FPGA Transport & Dynamic Broker (`84A`, `DAB-1434`)

The transport and broker layer splits cleanly between `elysian-fpga-transport` (in `Elysia`) and `elysian-fpga-broker` (in `elysian-realm`), composing directly with the Wave 83 `elysia-fpga-mgr` PR/DFX decoupler and `elysia-hotplug-bus` surprise-removal tracker:

- **Capability leasing & preemption**: slots transition through `Idle -> Reserved -> Decoupled -> Programming -> Operating -> Idle`, with `Faulted` strictly absorbing until explicit reset.
- **IOMMU-bound PR regions**: every broker lease binds a page-aligned, non-poison DMA region and rejects overlapping or unaligned allocations before reconfiguration.
- **Deterministic mock fabric**: host tests and proofs verify lease rollback and preemption without physical PCIe/CXL/USB-JTAG hardware (`[hardware-blocked]` for silicon gates).

## 41.2 Dynamic Accelerator Cores & Graceful Fallback (`84B`, `DAB-1435`)

`Elysia/crates/drivers/elysia-fpga-accel` (`#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`) defines clean-room synthesizable RTL templates and pure-safe offload drivers covering video codecs (`AV1`/`HEVC`), AI vision/ISP, AI audio/DSP, wire-rate networking/firewall offload, and ZFS/crypto (`BLAKE3`/`AES-GCM`/`LZ4`). Whenever physical FPGA fabric is absent, poisoned (`0xFFFF_FFFF`), or faulted, workloads fall back fail-closed to CPU or GPU execution paths.

## 41.3 Clean-Room Pure-Rust EDA Frontends & Synthesis (`84D`, `84E`)

- **Typed RTLIR & frontends (`84D`, `DAB-1437`)**: `elysian-eda-ir`, `elysian-sv` (SystemVerilog/Verilog), and `elysian-vhdl` (VHDL) are implemented clean-room in pure safe Rust (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`) with explicit recursion and allocation caps against adversarial parser DoS.
- **Synthesis & AIG/MIG mapping (`84E`, `DAB-1438`)**: `elysian-synth` performs structural hashing, constant propagation, dead-code elimination, rewriting, and K-LUT / DSP48 / BRAM technology mapping with built-in truth-table equivalence checking. Zero GPL code from YosysHQ, GHDL, or ABC is copied; external tools are optional differential oracles only.

## 41.4 Independent Adversarial Audit (`84C`, `DAB-1436`)

`crates/elysian-fpga-eda-audit` exercises rogue AXI/PCIe DMA escapes, PR decoupler glitches, bitstream anti-rollback downgrades, MMIO poisoning (`DAB-1213`), and malformed SV/VHDL/AIG inputs across the `M24`/`M25` stack.

## 41.5 Zen 5 Benchmark Summary (`84F`)

Full data and the `#4318` 4-point Security-Invariant Preservation Audit live in [M24 FPGA Fabric & M25 Pure-Rust EDA Benchmarks](../../benchmarks/m24-m25-fpga-eda-zen5.md) (`AMD Ryzen 9 9950X3D`, `Linux 7.3.8 x86_64`, `--release`):

| Metric | `p50` | `p95` | `p99` | Status |
| --- | ---: | ---: | ---: | --- |
| `broker_lease_cycle_10k` | `20 ns` | `20 ns` | `20 ns` | Within `1,000 us` budget (control plane only) |
| `accel_desc_frame_10k` | `20 ns` | `20 ns` | `30 ns` | 32-byte wire frame + tag + poison check |
| `cpu_fallback_fnv256_10k` | `200 ns` | `200 ns` | `200 ns` | Pure-CPU fallback baseline (`10.00x` vs descriptor framing) |
| `aig_strash_5k` (`11 -> 5` nodes) | `4.12 us` | `4.57 us` | `5.89 us` | `yosys`/`abc`: `[env-blocked]` |

Physical FPGA silicon reconfiguration and DMA throughput remain `[hardware-blocked]`.
