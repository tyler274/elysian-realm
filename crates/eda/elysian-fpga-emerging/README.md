# `elysian-fpga-emerging`

Clean-room (`MIT OR Apache-2.0`), `#![no_std]` (`+ alloc`),
`#![forbid(unsafe_code)]` FPGA backend implementing
`elysian_fpga_db::backend::FpgaVendorBackend` for emerging and Chinese FPGA
families (`DAB-1447`, Milestone M27.3).

## Supported Vendors & Parts

- **Gowin** (`FpgaVendor::Gowin`): `gw1n-9` (`GW1N`), `gw2a-18` (`GW2A`),
  `gw5a-25` (`GW5A`).
- **Anlogic** (`FpgaVendor::OpenSilicon`, `anlogic-*`): `eg4s20` (`EG4S`),
  `ph1a90` (`PH1A`).
- **Efinix** (`FpgaVendor::Efinix`): `trion-t20` (`Trion`), `titanium-ti60`
  (`Titanium`).
- **Cologne Chip** (`FpgaVendor::OpenSilicon`, `colognechip-gatemate`):
  `gatemate-a1` (`GateMate`).
- **Pango Micro** (`FpgaVendor::OpenSilicon`, `pango-*`): `pg2l50h` (`Logos`),
  `pgt30g` (`Titan`).

## Fail-Closed Bitstream Security

- Rejects mid-stream CRC reset (`CMD_RCRC`) once `IDCODE`, frame writes, or CRC
  verification has started.
- Rejects post-CRC trailing `IDCODE`, `FAR`, `FDRI`, `ECC`, or duplicate `CRC`
  injections (allows only `CMD_START`/`CMD_DESYNC` post-CRC).
- Rejects any packet whose payload length does not match its exact register
  contract (`TruncatedBitstream`), with zero silent fallthrough.
- Blocks writes targeting `is_static_protected` configuration frames.

Physical silicon programming is `[hardware-blocked]` in host-only CI.

## Verification

- Verus proof: `formal/verus/w86c_fpga_emerging.rs`
- Proof manifest drop-in: `formal/proof-manifest.d/w86c-fpga-emerging.toml`
- Kani harnesses: `src/kani_proofs.rs` (zero `kani::assume`)
- Host & Miri tests: `tests/emerging_tests.rs`
