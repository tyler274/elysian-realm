# M24/M25 FPGA Fabric and Rust EDA Security Audit (`DAB-1436`)

Independent Purple-Team security audit baseline for Wave 84 (`M24.5`,
`DAB-1213`) covering discrete PCIe/CXL/USB-JTAG FPGA transports (`84A`),
dynamic accelerator cores (`84B`), SystemVerilog/VHDL frontends and typed RTLIR
(`84D`), and AIG/MIG synthesis and LUT mapping (`84E`).

## FPGA Fabric Threat Matrix

| Scenario | Threat / Failure Mode | Mandatory Invariant | Automated Gate |
| --- | --- | --- | --- |
| Rogue AXI/PCIe DMA escape | Accelerator reads/writes host RAM outside its assigned IOVA window | Non-zero IOMMU domain, 4 KiB alignment, overflow-free bounds, `0xFFFF_FFFF` / `u64::MAX` poison rejection, strict disjointness from host RAM | `audit_fpga_dma_window`, Verus, Kani |
| PR/DFX decoupler glitch | Static logic receives spurious bus activity or stale DMA during partial reconfiguration | Requires `bridge_decoupled && dma_quiesced && iotlb_invalidated && !glitch_detected` | `audit_pr_decoupler_gate`, Verus, Kani |
| Bitstream poisoning / downgrade | Forged, corrupted, or rolled-back bitstream replaces active logic | Valid magic, TPM2 PCR index `0..=23`, monotonic `candidate_epoch >= floor_epoch`, verified SHA-384 digest and Ed25519 signature | `audit_bitstream_trust`, Verus, Kani |
| Hardware watchdog rollback | Faulted accelerator hangs or promotes unhealthy image | Watchdog expiration or unhealthy image mandates golden-image rollback; absorbing `WATCHDOG_FAULT_LATCHED` blocks re-arm and healthy commit | `audit_watchdog_rollback`, `AtomicFpgaWatchdogLatch`, Verus, Kani, Loom |

## EDA Frontend Security Criteria (`84D` / `84E` Review)

1. **Zero GPL/CDDL source copied**: pure-Rust clean-room `MIT OR Apache-2.0`
   only; external `yosys`/`abc`/`ghdl` strictly as optional differential oracles.
2. **Bounded parser DoS caps**: reject inputs exceeding `MAX_EDA_INPUT_BYTES`
   (`16 MiB`), `MAX_EDA_AST_DEPTH` (`128`), `MAX_EDA_NODES` (`100_000`), or
   invalid bitvector widths (`0` or `> 4096`).
3. **No NUL/control byte smuggling**: fail closed on NUL or unexpected control
   bytes inside SV/VHDL/AIG inputs.
4. **No stack-overflow recursion**: delimiter bombs and deeply nested ASTs must
   return typed errors without panicking or exhausting the stack.

## Honest Verification Scope

- Offline pure-safe Rust (`#![forbid(unsafe_code)]`), Verus, Kani (`0`
  `kani::assume`), Loom DPOR, and Miri Tree Borrows strict-provenance leak-ON.
- Physical PCIe/CXL/USB-JTAG FPGA boards, PR/DFX silicon glitch tests, and
  hardware watchdog timer measurements remain `[hardware-blocked]` pending
  physical FPGA lab hardware.
