# M27 Multi-Vendor FPGA, Zed Studio, HW-DBG & Composed EDA Benchmarks (Zen 5)

Measured live on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `--release`) for Wave 92 Track `92A-1` (`DAB-1449`, base `3e10132e`).

## 1. End-to-End Composed Corpus Summary (`tests/eda-conformance-baseline.json`)

The composed FPGA/EDA conformance floor expands from `20` crates (`88` tests) to **`23` crates (`122` tests, `0` failures)** by adding `elysian-hw-formal` (`17` tests), `elysian-sim` (`9` tests), and `elysian-sta` (`8` tests) alongside the M24-M27 vendor DBs, Zed Studio, probe/HW-DBG, MCP, and P&R suites.

## 2. Live Zen 5 `--release` Differential Benchmarks

### 2.1. `elysian-fpga-eda-bench` (`cargo +1.100.1 run --locked --release -p elysian-fpga-eda-bench --bin fpga-eda-bench`)

| Stage | `p50` | `p95` | `p99` | `max` | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `broker_lease_cycle_10k` | `20 ns` | `20 ns` | `20 ns` | `360 ns` | `within_sub_ms_p99: true` |
| `accel_desc_frame_10k` | `20 ns` | `30 ns` | `40 ns` | `2,720 ns` | `10.00x` (`100000 bps`) vs CPU FNV-256 fallback |
| `cpu_fallback_fnv256_10k` | `200 ns` | `210 ns` | `210 ns` | `10,229 ns` | Pure-CPU fallback path |
| `aig_strash_5k` | `3,440 ns` | `3,470 ns` | `4,550 ns` | `32,020 ns` | `raw_ops=11` -> `strashed_nodes=5` |

### 2.2. `elysian-pnr-sta-bench` (`cargo +1.100.1 run --locked --release -p elysian-pnr-sta-bench --bin pnr-sta-bench`)

| Stage | `p50` | `p95` | `p99` | `max` | Within Budget (`p99`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `sim_4state_64x16_5k` | `420 ns` | `430 ns` | `440 ns` | `3,440 ns` | `true` |
| `lec_miter_6in_5k` | `20 ns` | `20 ns` | `20 ns` | `30 ns` | `true` |
| `place_legality_64c_5k` | `590 ns` | `1,030 ns` | `1,050 ns` | `5,630 ns` | `true` |
| `route_drc_192p_5k` | `4,470 ns` | `7,300 ns` | `8,680 ns` | `89,779 ns` | `true` |
| `sta_mcmm_2x64_5k` | `100 ns` | `110 ns` | `110 ns` | `160 ns` | `true` |
| `dfx_isolation_64w_5k` | `20 ns` | `30 ns` | `40 ns` | `210 ns` | `true` |

## 3. External Oracle & Physical Hardware Availability

| Component | Status | Reason |
| --- | --- | --- |
| `yosys`, `verilator`, `iverilog`, `ghdl`, `sby`, `eqy`, `nextpnr-xilinx`, `nextpnr-ecp5`, `nextpnr-ice40`, `sta`, `openroad` | `[env-blocked]` | Absent from host `PATH` |
| `VK_KHR_cooperative_matrix` / `VK_KHR_ray_query` dispatch | `[env-blocked]` | CPU reference benchmark crates do not wire a live Vulkan ICD dispatch harness |
| `usb_passthrough_non_storage`, `physical_ultra96v2_hil` | `[hardware-blocked]` | No physical JTAG probe or Ultra96-V2 board attached |

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Honest Blocked-Gate Accounting**: `tests/eda-conformance-baseline.json` and `tests/test_fpga_corpus_e2e.py` fail closed if either `usb_passthrough_non_storage` or `physical_ultra96v2_hil` is dropped or if any crate/test total disagrees with `non_regressing_floor`.
2. **Bounds & Clean-Room Isolation**: All 23 crates enforce `MIT OR Apache-2.0` licensing, zero GPL/CDDL source vendored, zero external C dependencies in core pure-Rust paths, and `#![forbid(unsafe_code)]` on every pure-Rust FPGA/EDA library crate.
3. **Fail-Closed Verification**: GPU-proposed placements, routings, and STA slacks pass CPU legality/DRC/slack checks before acceptance; vendor bitstream backends reject mid-stream CRC wipes and trailing injections.
4. **Reproducibility**: All benchmark numbers above come verbatim from live `--release` invocations on this Zen 5 host with zero fabricated external-oracle or silicon figures.
