# elysian-fpga-eda-audit

Pure-safe `#![no_std]` (`+ alloc`, `#![forbid(unsafe_code)]`, zero external
runtime dependencies) independent Purple-Team security auditor for Wave 84
(`DAB-1436`, `M24.5`, `DAB-1213`).

## What it covers

- **Rogue AXI/PCIe DMA escape**: `audit_fpga_dma_window` enforces non-zero
  IOMMU domain, page alignment, overflow-free bounds, `0xFFFF_FFFF` /
  `u64::MAX` poison rejection, and strict disjointness from protected host RAM.
- **PR/DFX decoupler glitch**: `audit_pr_decoupler_gate` blocks partial
  reconfiguration unless bridges are decoupled, DMA is quiesced, IOTLB is
  invalidated, and no decoupler glitch was observed.
- **Bitstream poisoning & anti-rollback downgrade**: `audit_bitstream_trust`
  requires valid magic, digest, signature, PCR index (`0..=23`), and monotonic
  `candidate_epoch >= floor_epoch`.
- **Hardware watchdog rollback**: `audit_watchdog_rollback` forces golden-image
  fallback whenever a watchdog expires or the new image is unhealthy.
- **Adversarial SV/VHDL/AIG parser DoS bounds**: `audit_eda_parse_limits` and
  `audit_adversarial_eda_payload` bound AST nesting depth, node count,
  bitvector width, input size, and reject NUL/control bytes.
- **Lock-free fault latch**: `AtomicFpgaWatchdogLatch` with strictly absorbing
  `WATCHDOG_FAULT_LATCHED` bit and `#[cfg(all(test, loom))]` DPOR tests.

## Verification

- Verus standalone: `formal/verus/w84c_fpga_eda_audit.rs`
- Proof manifest: `formal/proof-manifest.d/w84c-fpga-eda-audit.toml`
- Security audit doc: `docs/security/m24-m25-fpga-eda-audit.md`
