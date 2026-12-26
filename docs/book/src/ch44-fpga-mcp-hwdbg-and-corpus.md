# Chapter 44. Agentic FPGA MCP, Hardware Debugging, and Composed Conformance Corpus (`M27`)

Completing `M27`, Elysian pairs its multi-vendor FPGA backends and Zed Studio
with an agent-friendly Model Context Protocol surface, pure-Rust JTAG/SWD/DAP
hardware debugging, and a non-regressing 23-crate conformance corpus.

## 44.1. Closed-Loop Debug & Probe Stack (`M27.7`)

- **`elysian-probe`**: Implements the IEEE 1149.1 16-state JTAG TAP FSM
  (preserving the 5-cycle reset invariant), SWD header/parity/ACK codec, cJTAG
  escape descriptors, wire codecs for FTDI MPSSE, Xilinx XVC, Altera
  USB-Blaster, CMSIS-DAP, Digilent, Gowin, and Lattice probes (`PROBE_CATALOG`
  honestly marks all 7 physical probes `HardwareBlocked`), `MockDebugProbe`,
  and `AtomicProbeSessionLatch`.
- **`elysian-hw-dbg`**: Adds multi-TAP IDCODE discovery, BSDL boundary-scan
  validation, strictly read-only non-destructive frame readback validation,
  AXI4-Lite/Wishbone/Avalon-MM ILA/VIO IP generation with glitch-free
  clock-step/breakpoint gating, Ultra96-V2 CoreSight CTI to PL ILA
  cross-trigger one-shot loop breaking, bounded Zed-compatible DAP
  `Content-Length` framing, and `AtomicDebugRunLatch`.

## 44.2. Composed 23-Crate Conformance Corpus (`DAB-1449`)

The baseline at `tests/eda-conformance-baseline.json` (validated by
`tests/test_fpga_corpus_e2e.py`) expands the non-regressing floor from `20`
crates (`88` tests) to **`23` crates (`122` tests, `0` failures)** by adding
`elysian-hw-formal` (`17`), `elysian-sim` (`9`), and `elysian-sta` (`8`).

Live Zen 5 `--release` timings recorded in
`docs/benchmarks/m27-fpga-eda-benchmarks.md` confirm sub-microsecond median
verification gates across `elysian-fpga-eda-bench` (`broker_lease_cycle_10k`:
`p50 = 20 ns`, `accel_desc_frame_10k`: `p50 = 20 ns`, `10.00x` vs FNV-256
fallback) and `elysian-pnr-sta-bench` (`sta_mcmm_2x64_5k`: `p50 = 100 ns`,
`dfx_isolation_64w_5k`: `p50 = 20 ns`, `lec_miter_6in_5k`: `p50 = 20 ns`,
`sim_4state_64x16_5k`: `p50 = 420 ns`).

External GPL oracles (`yosys`, `verilator`, `iverilog`, `ghdl`, `sby`, `eqy`,
`nextpnr-*`, `sta`, `openroad`) remain honestly tagged `[env-blocked]`, while
non-storage USB passthrough and physical Ultra96-V2 HIL remain tagged
`[hardware-blocked]`.
